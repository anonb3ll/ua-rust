//! Tool definitions, the registry and the governed call wrapper.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio_util::either::Either;
use tracing::Instrument;
use ua_core::{Caller, PrincipalKind, UaError, UaResult};
use ua_store::hold::Hold;
use ua_store::tool_calls::ToolCallsWrite;
use ua_store::{EventInput, ledger};

use crate::admission::{self, Admission, Limits};
use crate::approvals::{self, GateOutcome};
use crate::hub::Hub;
use crate::org_limits::{Permit, Work};
use crate::policy::{self, Verdict};
use crate::routes::Route;

/// What a tool receives besides its arguments.
#[derive(Clone)]
pub struct ToolCtx {
    pub hub: Hub,
    pub caller: Caller,
    /// Effective compiled profile resolved by [`Registry::admit`] (including
    /// any org scoping, policy overlay, or incomparable-subset intersection).
    /// `None` only when a test constructs `ToolCtx` directly outside
    /// [`Registry::call`]; helper methods fall back to [`resolve_effective`].
    pub resolved_profile: Option<Arc<ua_core::ResolvedProfile>>,
}

impl ToolCtx {
    /// The caller's effective resolved profile for this call, preserving any
    /// policy overlay or incomparable-subset intersection computed at admission.
    pub fn resolved_profile(&self) -> Option<Arc<ua_core::ResolvedProfile>> {
        if let Some(ref p) = self.resolved_profile {
            return Some(Arc::clone(p));
        }
        match resolve_effective(&self.hub, &self.caller) {
            EffectiveProfile::Resolved { resolved, .. } => Some(resolved),
            EffectiveProfile::PolicyUnavailable(_) | EffectiveProfile::UnknownProfile(_) => None,
        }
    }

    /// Whether this call's effective profile allows `tool`.
    pub fn allows_tool(&self, tool: &str) -> bool {
        !self.caller.enforce_profile || self.resolved_profile().is_some_and(|p| p.allows_tool(tool))
    }

    /// Whether this call's effective profile allows `action` on consolidated `tool`.
    pub fn allows_action(&self, tool: &str, action: &str) -> bool {
        !self.caller.enforce_profile
            || self
                .resolved_profile()
                .is_some_and(|p| p.allows_action(tool, action, self.hub.profile_catalog().universe()))
    }

    /// Whether this call's effective profile may reach `standalone` directly or
    /// via an allowed consolidated manager action.
    pub fn allows_routed(&self, standalone: &str) -> bool {
        !self.caller.enforce_profile || self.resolved_profile().is_some_and(|p| p.allows_routed(standalone))
    }
    /// Whether the caller holds operator authority over organization
    /// `org`'s own rows ([`ua_org::authz::holds_org_operator`]): the hub
    /// operator in the default organization, the organization's active owner
    /// in any other. Never call it inside a write transaction (an in-memory
    /// store reads on the writer); call `holds_org_operator` on the
    /// transaction there.
    pub(crate) fn org_operator(&self, org: &str) -> UaResult<bool> {
        self.hub.db().read(|c| ua_org::authz::holds_org_operator(c, self.hub.cfg(), &self.caller, org))
    }

    /// [`ToolCtx::org_operator`] as an `authority_required` refusal.
    pub(crate) fn require_org_operator(&self, org: &str) -> UaResult<()> {
        self.hub
            .db()
            .read(|c| ua_org::authz::require_org_operator_authority(c, self.hub.cfg(), &self.caller, org))
    }
}

/// Admission-time approval-gating metadata scoped around a tool handler
/// execution (`#3488`).
#[derive(Clone, Default)]
pub(crate) struct RegistryGateContext {
    /// Whether the current registry call is approval-gated by `always_gated`,
    /// `approval_tools`, or a policy `require_approval` rule.
    pub(crate) gated: bool,
    /// Matched policy rule name (if any) for attribution on handler-gated
    /// approvals and ledger events.
    pub(crate) policy_rule: Option<String>,
    /// Policy digest observed at admission, checked inside handler gates so
    /// mid-admission policy drift fails closed.
    pub(crate) admission_policy_digest: Option<String>,
}

tokio::task_local! {
    /// Admission-time gating metadata read by `gates_in_handler` tools (such as
    /// `dispatch_task`, `dispatch_resume`, `managed_secret_set`, and
    /// `github_credential_set`) and `run_cmd`'s `force_gate`.
    static REGISTRY_GATE_CTX: RegistryGateContext;
}

/// Active cooperative cancellation context for an outer cancellable call.
///
/// Each [`DeferredCall::finish_cancellable`] creates its own fresh
/// `cooperative_depth` counter so leaf handlers abort immediately when `token`
/// fires (`cooperative_depth == 0`), while parent handlers (such as
/// `workflow_run`) with an active nested [`DeferredCall::finish`] or guarded
/// write (`cooperative_depth > 0`) grant a brief grace window for the child to
/// abort cleanly, kill child processes, release reservations, and record its
/// own `'cancelled'` `tool_calls` row before falling back to abort.
#[derive(Clone)]
struct CancelScope {
    token: tokio_util::sync::CancellationToken,
    cooperative_depth: Arc<std::sync::atomic::AtomicUsize>,
}

tokio::task_local! {
    static CANCEL_SCOPE: Option<CancelScope>;
}

/// Cooperative grace window an outer cancellable call waits for active nested
/// calls to unwind and record `'cancelled'` before forcefully aborting.
const NESTED_CANCEL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Scope `token` as the cooperative cancellation token for `f`.
pub async fn scope_cancel_token<F: Future>(token: tokio_util::sync::CancellationToken, f: F) -> F::Output {
    let scope = CancelScope { token, cooperative_depth: Arc::new(std::sync::atomic::AtomicUsize::new(0)) };
    CANCEL_SCOPE.scope(Some(scope), f).await
}

/// The cooperative cancellation token attached to the current task, if any.
pub fn current_cancel_token() -> Option<tokio_util::sync::CancellationToken> {
    CANCEL_SCOPE.try_with(|s| s.as_ref().map(|c| c.token.clone())).ok().flatten()
}

/// True when the current task has an active cancellation token that has fired.
pub(crate) fn is_cancelled() -> bool {
    current_cancel_token().is_some_and(|t| t.is_cancelled())
}

/// RAII guard incrementing a parent [`CancelScope`]'s `cooperative_depth` while
/// a nested call or critical DB write is actively unwinding on cancellation.
pub(crate) struct CooperativeGuard {
    depth: Arc<std::sync::atomic::AtomicUsize>,
}

impl CooperativeGuard {
    fn new(depth: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        depth.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self { depth }
    }
}

impl Drop for CooperativeGuard {
    fn drop(&mut self) {
        self.depth.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Enter a brief cooperative section within the current [`CancelScope`] (if
/// any) so an outer [`DeferredCall::finish_cancellable`] waits briefly for it
/// to settle cleanly rather than dropping it mid-write.
pub(crate) fn enter_cooperative_section() -> Option<CooperativeGuard> {
    CANCEL_SCOPE
        .try_with(|s| s.as_ref().map(|c| CooperativeGuard::new(c.cooperative_depth.clone())))
        .ok()
        .flatten()
}

fn is_cancelled_err(err: &UaError) -> bool {
    err.reason_code() == Some("cancelled")
}

/// True while running a tool handler whose registry gate plan requires approval
/// (via `always_gated`, `approval_tools`, or a policy `require_approval` rule).
pub(crate) fn registry_gated() -> bool {
    REGISTRY_GATE_CTX.try_with(|c| c.gated).unwrap_or(false)
}

/// Admission-time approval-gating context (matched policy rule name and
/// admission policy digest) for handlers that own their approval gate.
pub(crate) fn registry_gate_context() -> RegistryGateContext {
    REGISTRY_GATE_CTX.try_with(Clone::clone).unwrap_or_default()
}

type BoxFut = Pin<Box<dyn Future<Output = UaResult<Value>> + Send>>;
type Handler = Arc<dyn Fn(ToolCtx, Value) -> BoxFut + Send + Sync>;

/// One registered tool.
#[derive(Clone)]
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub family: &'static str,
    /// JSON Schema (2020-12) for the arguments object.
    pub input_schema: Value,
    /// True when the tool never changes state.
    pub read_only: bool,
    /// Optional argument name that enforces same-transaction idempotency for
    /// this mutating tool (`docs/workflow-graph.md` §5c). Only set on tools
    /// whose idempotency check and key insert run in the same `WriteTx` as
    /// the domain mutation.
    pub idempotency_arg: Option<&'static str>,
    /// True when the tool always needs a one-time human approval, whatever
    /// the configuration says (merges, deletes, restarts).
    pub always_gated: bool,
    /// True when this tool explicitly opts in to asynchronous execution under
    /// the MCP `2026-07-28` `io.modelcontextprotocol/tasks` extension
    /// (SEP-2663, task `#3412`). Default `false`; never combinable with
    /// `always_gated` or `secret_args`.
    pub task_eligible: bool,
    /// True when this tool explicitly opts in to reusable approval passes
    /// (`docs/approvals.md` §2.3, `#3185` Slice 1). Default `false`; never
    /// combinable with `always_gated`, `secret_args`, or `gates_in_handler`.
    pub reusable_pass_allowed: bool,
    /// True when the tool is an emergency safety control (such as
    /// `dispatch_kill_switch`) that must never be parked behind an approval
    /// gate — neither `approval_tools` nor a policy `require_approval` rule
    /// may block an operator from pulling it.
    pub never_gated: bool,
    /// True when the handler evaluates the approval gate itself, on a payload
    /// bound to values it resolves (config, task, run), so the registry does
    /// not gate on the bare arguments.
    pub gates_in_handler: bool,
    /// An argument that, when present (not null), moves the approval gate
    /// into the handler for that call: the handler then checks an
    /// alternative authority (a policy authorization) on resolved values.
    pub handler_gate_arg: Option<&'static str>,
    /// When set, the approval gate binds this projection of the arguments
    /// instead of the arguments themselves, so a value that must never be
    /// stored (a secret) is not parked in the approvals table.
    pub gate_payload: Option<GatePayload>,
    /// Calls whose handler may ask the approval gate itself, on values it
    /// resolves, besides any registry gate: such a call cannot be requested
    /// ahead (`POST /api/approvals/request` answers 409). Unlike
    /// [`ToolDef::gates_in_handler`] it does not change the call path.
    pub handler_may_gate: HandlerGate,
    /// An argument carries a secret (a token or credential value). Gating
    /// such a tool needs a `gate_payload` projection; without one the gate
    /// refuses rather than park the secret (`secret_args_unprojected`).
    pub secret_args: bool,
    /// For a `read_only` tool that still writes something on some calls
    /// (access counters, a heartbeat): true for the calls that do. Such a
    /// call always records its `tool_calls` row, even inside
    /// [`page_reads`].
    pub side_effects: Option<SideEffects>,
    /// A refusal decided on the configuration, caller and arguments alone
    /// (no database read), checked after
    /// admission and before any approval gate: a call it refuses parks no
    /// approval and runs nothing (it is recorded as a failed call).
    pub pre_gate: Option<PreGate>,
    /// Deserializes arguments into the tool's typed argument struct, so a
    /// request can be checked without running the handler.
    check: Checker,
    handler: Handler,
}

type Checker = Arc<dyn Fn(&Value) -> UaResult<()> + Send + Sync>;

/// Which calls of a tool may gate inside its handler.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HandlerGate {
    /// Never: only the registry gate applies.
    #[default]
    Never,
    /// Any call.
    Always,
    /// Calls whose `action` argument is one of these.
    Actions(&'static [&'static str]),
    /// Calls that carry this argument (not null).
    WithArg(&'static str),
}

/// See [`ToolDef::pre_gate`].
pub type PreGate = fn(&ua_core::Config, &Caller, &Value) -> UaResult<()>;

/// Maps a call's arguments to the payload its approval binds.
pub type GatePayload = fn(&ua_core::Config, &Value) -> Value;

/// Whether one call of a read-only tool has a side effect (see
/// [`ToolDef::side_effects`]).
pub type SideEffects = fn(&Value) -> bool;

impl std::fmt::Debug for ToolDef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolDef").field("name", &self.name).field("family", &self.family).finish()
    }
}

impl ToolDef {
    /// The handler alone: no admission, gate or `tool_calls` row. Only for
    /// [`crate::routes::run_standalone`], a consolidated tool's action that
    /// runs this tool's handler after the registry gated the call under this
    /// tool's name.
    pub(crate) fn run_routed(&self, ctx: ToolCtx, args: Value) -> BoxFut {
        (self.handler)(ctx, args)
    }

    pub fn family(mut self, family: &'static str) -> Self {
        self.family = family;
        self
    }

    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Declare the argument name that provides same-transaction idempotency
    /// for this mutating tool (see [`ToolDef::idempotency_arg`]).
    pub fn idempotency_arg(mut self, arg: &'static str) -> Self {
        self.idempotency_arg = Some(arg);
        self
    }

    pub fn always_gated(mut self) -> Self {
        assert!(
            !self.reusable_pass_allowed,
            "tool {} cannot combine always_gated with reusable_pass_allowed",
            self.name
        );
        assert!(!self.task_eligible, "tool {} cannot combine always_gated with task_eligible", self.name);
        self.always_gated = true;
        self
    }

    /// Opt this tool into asynchronous execution under the MCP `2026-07-28`
    /// `io.modelcontextprotocol/tasks` extension (SEP-2663, task `#3412`).
    /// Default `false`; never combinable with `always_gated` or `secret_args`.
    pub fn task_eligible(mut self) -> Self {
        assert!(
            !self.always_gated && !self.secret_args,
            "tool {} cannot enable task_eligible alongside always_gated or secret_args",
            self.name
        );
        self.task_eligible = true;
        self
    }

    /// Opt this tool into scoped reusable approval passes (`docs/approvals.md`
    /// §2.3, `#3185` Slice 1). Never combinable with `always_gated`,
    /// `secret_args`, or `gates_in_handler`.
    pub fn reusable_pass_allowed(mut self) -> Self {
        assert!(
            !self.always_gated && !self.secret_args && !self.gates_in_handler,
            "tool {} cannot enable reusable_pass_allowed alongside always_gated, secret_args, or gates_in_handler",
            self.name
        );
        self.reusable_pass_allowed = true;
        self
    }

    /// Exempt this tool from every approval gate (`approval_tools` and policy
    /// `require_approval` rules). Reserved for emergency safety controls that
    /// must stay immediately reachable even when the queue they halt is busy
    /// or misconfigured.
    pub fn never_gated(mut self) -> Self {
        self.never_gated = true;
        self
    }

    /// The handler calls `approvals::gate` itself with a resolved payload.
    /// It can then refuse a call bound to fail before a human is asked.
    pub fn gates_in_handler(mut self) -> Self {
        assert!(
            !self.reusable_pass_allowed,
            "tool {} cannot combine gates_in_handler with reusable_pass_allowed",
            self.name
        );
        self.gates_in_handler = true;
        self
    }

    /// When a call carries argument `arg`, the handler gates itself (see
    /// [`ToolDef::handler_gate_arg`]); without it the registry gate applies.
    pub fn handler_gates_with(mut self, arg: &'static str) -> Self {
        self.handler_gate_arg = Some(arg);
        self
    }

    fn handler_gates(&self, args: &Value) -> bool {
        self.gates_in_handler
            || self.handler_gate_arg.is_some_and(|k| args.get(k).is_some_and(|v| !v.is_null()))
    }

    /// The handler may gate this call itself (see [`ToolDef::handler_may_gate`]).
    pub fn handler_may_gate(mut self, when: HandlerGate) -> Self {
        self.handler_may_gate = when;
        self
    }

    /// An argument carries a secret (see [`ToolDef::secret_args`]).
    pub fn secret_args(mut self) -> Self {
        assert!(
            !self.reusable_pass_allowed,
            "tool {} cannot combine secret_args with reusable_pass_allowed",
            self.name
        );
        assert!(!self.task_eligible, "tool {} cannot combine secret_args with task_eligible", self.name);
        self.secret_args = true;
        self
    }

    /// The calls for which `f` is true write something although the tool is
    /// read-only (see [`ToolDef::side_effects`]).
    pub fn side_effects(mut self, f: SideEffects) -> Self {
        self.side_effects = Some(f);
        self
    }

    pub(crate) fn has_side_effects(&self, args: &Value) -> bool {
        self.side_effects.is_some_and(|f| f(args))
    }

    /// Whether this call's approval is (or may be) decided inside the
    /// handler on values only it resolves, so it cannot be requested ahead.
    pub fn handler_decides(&self, args: &Value) -> bool {
        self.handler_gates(args)
            || match self.handler_may_gate {
                HandlerGate::Never => false,
                HandlerGate::Always => true,
                HandlerGate::Actions(list) => {
                    args.get("action").and_then(Value::as_str).is_some_and(|a| list.contains(&a.trim()))
                }
                HandlerGate::WithArg(k) => {
                    args.get(k).is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
                }
            }
    }

    /// Check `args` against the tool's typed arguments (unknown fields are
    /// refused) without running it.
    pub fn check_args(&self, args: &Value) -> UaResult<()> {
        (self.check)(args)
    }
    /// Gate on `f(config, args)` rather than on the raw arguments.
    pub fn gate_payload(mut self, f: GatePayload) -> Self {
        self.gate_payload = Some(f);
        self
    }

    /// Refuse a call with `f` before any approval is parked (see
    /// [`ToolDef::pre_gate`]).
    pub fn pre_gate(mut self, f: PreGate) -> Self {
        self.pre_gate = Some(f);
        self
    }
}

/// Build a tool from a typed handler. `A` is the argument struct; derive
/// `Deserialize` and `JsonSchema` on it with `#[serde(deny_unknown_fields)]`.
pub fn tool<A, F, Fut>(name: &'static str, description: &'static str, f: F) -> ToolDef
where
    A: DeserializeOwned + JsonSchema + Send + 'static,
    F: Fn(ToolCtx, A) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = UaResult<Value>> + Send + 'static,
{
    let mut schema = serde_json::to_value(schemars::schema_for!(A)).unwrap_or_else(|_| json!({}));
    if let Some(obj) = schema.as_object_mut() {
        obj.remove("title");
        obj.entry("type").or_insert(json!("object"));
        obj.entry("properties").or_insert(json!({}));
    }
    let check: Checker = Arc::new(|raw: &Value| {
        let raw = if raw.is_null() { json!({}) } else { raw.clone() };
        serde_json::from_value::<A>(raw).map(drop).map_err(|e| UaError::invalid(e.to_string()))
    });
    let f = Arc::new(f);
    let handler: Handler = Arc::new(move |ctx, raw| {
        let f = f.clone();
        Box::pin(async move {
            let raw = if raw.is_null() { json!({}) } else { raw };
            let args: A = serde_json::from_value(raw).map_err(|e| UaError::invalid(e.to_string()))?;
            f(ctx, args).await
        })
    });
    ToolDef {
        name,
        description,
        family: "core",
        input_schema: schema,
        read_only: false,
        idempotency_arg: None,
        always_gated: false,
        task_eligible: false,
        reusable_pass_allowed: false,
        never_gated: false,
        gates_in_handler: false,
        handler_gate_arg: None,
        gate_payload: None,
        handler_may_gate: HandlerGate::Never,
        secret_args: false,
        side_effects: None,
        pre_gate: None,
        check,
        handler,
    }
}

/// The page composition a call runs in (see [`page_reads`]).
#[derive(Clone, Default)]
struct PageScope {
    /// The error code of the first inner read that failed.
    first_failure: Arc<std::sync::Mutex<Option<String>>>,
}

tokio::task_local! {
    static PAGE_READS: PageScope;
}

/// Run `f` as the composition of one page the hub renders itself for a
/// **verified human's browser session** (a Control Center `GET` page, or `GET
/// /api/board` with the session cookie). Adapters must not use it for any
/// other caller: an agent's reads would vanish from `agent_activity`,
/// `perf_summary` and `evidence_report`; use [`page_view`] instead.
///
/// Every call inside passes every check exactly as [`Registry::call`] always
/// does. A call that is *skip-eligible* (a `read_only` tool, no approval gate
/// applies, no side effect for these arguments, no policy-file reservation)
/// leaves no `tool_calls` row when it succeeds, so a page built from six or
/// eight reads does not serialise six or eight writes per view. A
/// skip-eligible call that fails is recorded with `page = 1`, which rate and
/// error calculations leave out (its successful siblings left no row).
/// Everything else records as usual: refusals reach the ledger, writes,
/// gated calls, side-effecting reads and, with a policy file loaded, every
/// call (its rate-limit reservation is a row). MCP and `/api/tools` calls
/// never run inside this scope.
pub async fn page_reads<F: Future>(f: F) -> F::Output {
    PAGE_READS.scope(PageScope::default(), f).await
}

/// [`page_reads`] for any caller that is not a verified human's browser
/// session: the inner skip-eligible reads leave no rows, and the view writes
/// one summary row of its own, tool `name`, with the composition's duration
/// and outcome (the first inner failure's code, else `ok`). The view stays
/// visible to `agent_activity`, `perf_summary` and `evidence_report` as one
/// call.
pub async fn page_view<F: Future>(hub: &Hub, caller: &Caller, name: &str, f: F) -> F::Output {
    let scope = PageScope::default();
    let first_failure = scope.first_failure.clone();
    let started_at = ua_core::time::now();
    let clock = std::time::Instant::now();
    let out = PAGE_READS.scope(scope, f).await;
    let outcome = first_failure.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let row = Row::new(
        caller,
        Recorded { tool: name, action_tool: None },
        started_at,
        clock.elapsed(),
        outcome.unwrap_or_else(|| "ok".into()),
        false,
        None,
        None,
    );
    insert_row(hub, row).await;
    out
}

/// Whether this call may leave no `tool_calls` row if it succeeds (see
/// [`page_reads`]).
fn skip_eligible(def: &ToolDef, args: &Value, gated: bool, reservation: Option<i64>) -> bool {
    def.read_only
        && !gated
        && !def.has_side_effects(args)
        && reservation.is_none()
        && PAGE_READS.try_with(|_| ()).is_ok()
}

/// Run blocking work (SQLite, filesystem) off the async runtime.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> UaResult<T> + Send + 'static) -> UaResult<T> {
    ua_store::hold::run(f).await
}

/// Extract and remove the generic `full_output` per-call opt-out flag from
/// `args` (task #3072) unless the tool declares its own `full_output` argument.
/// A non-boolean, non-null value is rejected as `invalid_argument`.
pub(crate) fn extract_full_output(def: &ToolDef, args: &mut Value) -> UaResult<bool> {
    let key = crate::families::workspace::outputs::RESULT_CAP_OPT_OUT_ARG;
    if def.input_schema.get("properties").and_then(Value::as_object).is_some_and(|p| p.contains_key(key)) {
        return Ok(false);
    }
    let Some(obj) = args.as_object_mut() else {
        return Ok(false);
    };
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(b),
        Some(_) => Err(UaError::invalid(format!("{key} must be a boolean"))),
    }
}

/// All registered tools by name.
#[derive(Default, Clone)]
pub struct Registry {
    tools: BTreeMap<&'static str, ToolDef>,
}

/// An admitted, pre-gated, approval-checked tool call ready to execute its
/// handler ([`Registry::start_deferred`]).
pub struct DeferredCall {
    hub: Hub,
    caller: Caller,
    actor: Option<ua_store::ledger::LedgerActor>,
    def: ToolDef,
    name: String,
    args: Value,
    resolved_profile: Arc<ua_core::ResolvedProfile>,
    reservation: ReservationGuard,
    routed: Option<String>,
    routed_def: Option<ToolDef>,
    gate_ctx: RegistryGateContext,
    page: bool,
    full_output: bool,
    span: tracing::Span,
    /// The organization's slot this call holds, when limits are on.
    permit: Option<Arc<Permit>>,
}

/// Task-local context captured once before spawning a policy-reserved work task
/// so both [`DeferredCall::finish`] and [`DeferredCall::finish_cancellable`]
/// forward the identical scope without duplicating task-local reads.
struct SpawnedCallScope {
    grant: Option<Arc<crate::grant::SessionGrant>>,
    crew: Option<String>,
    ui_session: Option<crate::people::UiSessionFence>,
    session_anchor: Option<String>,
    caller_provenance: Option<ua_core::CallerProvenance>,
    oauth_context: Option<ua_store::ledger::OAuthCallContext>,
    wf_observer: Option<crate::families::workflows::RunIdObserver>,
    cancel_scope: Option<CancelScope>,
    hold: Option<Hold>,
}

/// Run `fut` holding `hold`. Without one this is `fut` itself. A held future
/// is boxed, so nested calls add no stack frame depth.
fn held<F: Future>(hold: Option<Hold>, fut: F) -> impl Future<Output = F::Output> {
    match hold {
        Some(hold) => Either::Left(Box::pin(ua_store::hold::scope(hold, fut))),
        None => Either::Right(fut),
    }
}

/// [`held`] for a call's own permit.
fn permitted<F: Future>(permit: Option<&Arc<Permit>>, fut: F) -> impl Future<Output = F::Output> {
    held(permit.cloned().map(|p| p as Hold), fut)
}

/// What an adapter takes an organization's budget for ([`Registry::org_permit`]).
#[derive(Clone, Copy)]
pub enum Spend<'a> {
    /// The call it is about to make, at that call's own price.
    Call { name: &'a str, args: &'a Value },
    /// A request of several calls, or of work that is no call: `work` is what
    /// the strongest of them needs. `operation` names it in the permit.
    Work { operation: &'a str, work: Work },
}

impl SpawnedCallScope {
    /// The scope for the task that runs a policy-reserved call's own handler.
    ///
    /// Any configured policy file reserves every call, so this is how a hub
    /// with a policy runs a direct browser request. Such a request (`depth ==
    /// 0`) keeps the `#3467` self-approval capability: the task runs that same
    /// call and nothing else. A nested call (`depth > 0`) loses it here, as it
    /// does in [`scope_handler_call`].
    fn capture_for_call(depth: usize) -> Self {
        let mut scope = Self::capture_with_cancel(CANCEL_SCOPE.try_with(Clone::clone).ok().flatten());
        if depth == 0
            && let Some(fence) = scope.ui_session.as_mut()
        {
            fence.direct_owner_dispatch_self_approve =
                crate::people::current_ui_session().is_some_and(|f| f.direct_owner_dispatch_self_approve);
        }
        scope
    }

    fn capture_with_cancel(cancel_scope: Option<CancelScope>) -> Self {
        // Spawned / deferred calls never inherit ephemeral browser-session
        // approval capabilities (`#3457` narrow `approval_resolve` or `#3467`
        // direct owner `dispatch_task` self-approval). The one exception is a
        // direct call's own handler ([`Self::capture_for_call`]).
        let ui_session = crate::people::current_ui_session().map(|mut fence| {
            fence.narrow_approval_resolve = false;
            fence.direct_owner_dispatch_self_approve = false;
            fence
        });
        Self {
            grant: crate::grant::current(),
            crew: crate::families::messaging::current_crew_delivery(),
            ui_session,
            session_anchor: approvals::current_verified_session_anchor(),
            caller_provenance: approvals::current_caller_provenance(),
            oauth_context: ua_store::ledger::current_oauth_context(),
            wf_observer: crate::families::workflows::current_run_id_observer(),
            cancel_scope,
            hold: ua_store::hold::current(),
        }
    }

    async fn run<F>(self, actor: Option<ua_store::ledger::LedgerActor>, fut: F) -> F::Output
    where
        F: Future + Send,
    {
        let Self {
            grant,
            crew,
            ui_session,
            session_anchor,
            caller_provenance,
            oauth_context,
            wf_observer,
            cancel_scope,
            hold,
        } = self;
        let fut = held(hold, fut);
        let work = Box::pin(async move {
            match crew {
                Some(session_id) => crate::families::messaging::as_crew_delivery(session_id, fut).await,
                None => fut.await,
            }
        });
        CANCEL_SCOPE
            .scope(
                cancel_scope,
                crate::families::workflows::scope_run_id_observer(
                    wf_observer,
                    ua_store::ledger::scope_grant_attribution(
                        oauth_context,
                        approvals::with_caller_provenance(
                            caller_provenance,
                            approvals::with_verified_session_anchor(
                                session_anchor,
                                crate::people::scope_ui_session(
                                    ui_session,
                                    crate::grant::scope(grant, ua_store::ledger::scope_actor(actor, work)),
                                ),
                            ),
                        ),
                    ),
                ),
            )
            .await
    }
}

tokio::task_local! {
    /// Nesting depth of active `Registry` tool handler invocations on this
    /// task (`0` for a direct top-level call, `>= 1` inside any tool handler).
    static CALL_DEPTH: usize;
}

fn current_call_depth() -> usize {
    CALL_DEPTH.try_with(|d| *d).unwrap_or(0)
}

/// True when executing inside a nested tool call (`depth > 1`, since a direct
/// top-level handler runs with `CALL_DEPTH == 1`).
pub(crate) fn is_nested_call() -> bool {
    current_call_depth() > 1
}

/// Scope `CALL_DEPTH` (`depth + 1`) around a tool handler, preserving the
/// ephemeral `#3467` direct-browser self-approval capability at `depth == 0`
/// (so both direct `approval_resolve` and `coordination_manage(action="needs_you")`
/// see it) and stripping it for every nested call (`depth > 0`). A call that
/// runs in a spawned task follows the same rule in
/// [`SpawnedCallScope::capture_for_call`]; a cancellable one always loses it.
async fn scope_handler_call<F: Future>(depth: usize, fut: F) -> F::Output {
    let boxed = Box::pin(fut);
    if depth == 0 {
        CALL_DEPTH.scope(depth + 1, boxed).await
    } else {
        CALL_DEPTH.scope(depth + 1, crate::people::without_direct_owner_dispatch_self_approve(boxed)).await
    }
}

/// Scope `actor` and `oauth_ctx` on the heap so ledger attribution adds no
/// inline stack frame depth to recursive `Registry::start_deferred` /
/// `DeferredCall::finish*` / workflow calls. A caller without OAuth scopes an
/// explicit `None`, so a call nested in another caller's OAuth scope never
/// inherits that grant.
async fn scope_caller_ledger<F, T>(
    actor: Option<ua_store::ledger::LedgerActor>,
    oauth_ctx: Option<ua_store::ledger::OAuthCallContext>,
    fut: F,
) -> T
where
    F: Future<Output = T>,
{
    let boxed = Box::pin(fut);
    Box::pin(ua_store::ledger::scope_grant_attribution(
        oauth_ctx,
        ua_store::ledger::scope_actor(actor, boxed),
    ))
    .await
}

impl DeferredCall {
    /// Release any held policy reservation without executing the tool handler.
    pub async fn abort(mut self) {
        let permit = self.permit.take();
        permitted(permit.as_ref(), release_reservation(&mut self.reservation)).await;
    }

    /// Execute the prepared tool handler, record its `tool_calls` row and
    /// span outcome, and apply output-spill capping identically to
    /// [`Registry::call`].
    ///
    /// When running inside a [`scope_cancel_token`] / [`Self::finish_cancellable`]
    /// context (for example a workflow step calling `run_cmd` under a policy
    /// rate-limit), delegates to [`Self::finish_cancellable`] so nested steps
    /// abort cleanly, kill child processes, release reservations, and record
    /// their own `'cancelled'` `tool_calls` row instead of detaching.
    pub async fn finish(self) -> UaResult<Value> {
        if let Some(parent_scope) = CANCEL_SCOPE.try_with(Clone::clone).ok().flatten() {
            let _coop = CooperativeGuard::new(parent_scope.cooperative_depth);
            return match Box::pin(self.finish_cancellable(parent_scope.token)).await {
                Some(res) => res,
                None => Err(UaError::conflict_code("cancelled", "tool call cancelled")),
            };
        }
        let Self {
            hub,
            caller,
            actor,
            def,
            name,
            args,
            resolved_profile,
            mut reservation,
            routed,
            routed_def,
            gate_ctx,
            page,
            full_output,
            span,
            permit,
        } = self;

        let actor_for_work = actor.clone();
        let work = async {
            let ctx = ToolCtx {
                hub: hub.clone(),
                caller: caller.clone(),
                resolved_profile: Some(resolved_profile),
            };
            let started_at = ua_core::time::now();
            let clock = std::time::Instant::now();
            let result = if reservation.id().is_some() {
                // Ownership transfer: once all pre-execution gates pass and the
                // handler starts, the task running the work owns the reservation
                // until completion and `record_call`. If the caller (e.g. an HTTP
                // connection) disconnects while work is in flight, dropping the
                // JoinHandle detaches the task without releasing the reservation,
                // so already-started work that can still commit continues to count
                // against cooldowns and rate limits until it finishes.
                let depth = current_call_depth();
                let scope = SpawnedCallScope::capture_for_call(depth);
                let hub_owned = hub.clone();
                let caller_owned = caller.clone();
                let tool_name = name.clone();
                let action_tool = routed.clone();
                let actor_owned = actor_for_work;
                reservation.transfer_to_work();
                let handler_fut = CALL_DEPTH.scope(depth + 1, (def.handler)(ctx, args));
                let work = async move {
                    let result = REGISTRY_GATE_CTX.scope(gate_ctx, handler_fut).await;
                    if let Err(UaError::ApprovalRequired { tool, approval_id }) = &result {
                        crate::approvals::notify_pending(
                            &hub_owned,
                            caller_owned.org_id.as_str(),
                            tool,
                            *approval_id,
                        )
                        .await;
                        release_reservation(&mut reservation).await;
                        return result;
                    }
                    let rec = Recorded { tool: &tool_name, action_tool: action_tool.as_deref() };
                    record_call(
                        &hub_owned,
                        &caller_owned,
                        rec,
                        started_at,
                        clock.elapsed(),
                        &result,
                        &mut reservation,
                        false,
                    )
                    .await;
                    result
                };
                tokio::spawn(scope.run(actor_owned, work).instrument(tracing::Span::current()))
                    .await
                    .unwrap_or_else(|e| Err(UaError::internal(format!("tool call task failed: {e}"))))
            } else {
                let depth = current_call_depth();
                let result = REGISTRY_GATE_CTX
                    .scope(gate_ctx, scope_handler_call(depth, (def.handler)(ctx, args)))
                    .await;
                if let Err(UaError::ApprovalRequired { tool, approval_id }) = &result {
                    crate::approvals::notify_pending(&hub, caller.org_id.as_str(), tool, *approval_id).await;
                    return result;
                }
                let rec = Recorded { tool: &name, action_tool: routed.as_deref() };
                match (&result, page) {
                    (Ok(_), true) => {}
                    (Err(e), true) => {
                        let _ = PAGE_READS.try_with(|s| {
                            s.first_failure
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .get_or_insert(e.code().to_string());
                        });
                        record_call(
                            &hub,
                            &caller,
                            rec,
                            started_at,
                            clock.elapsed(),
                            &result,
                            &mut reservation,
                            true,
                        )
                        .await;
                    }
                    _ => {
                        record_call(
                            &hub,
                            &caller,
                            rec,
                            started_at,
                            clock.elapsed(),
                            &result,
                            &mut reservation,
                            false,
                        )
                        .await
                    }
                }
                result
            };

            match result {
                Ok(value) if !full_output => Ok(crate::families::workspace::outputs::maybe_spill_result(
                    &hub,
                    &caller,
                    &def,
                    routed_def.as_ref(),
                    value,
                )
                .await),
                other => other,
            }
        };

        let oauth_ctx = approvals::oauth_context_for_caller(&caller)?;
        let work = permitted(permit.as_ref(), work.instrument(span.clone()));
        let result = scope_caller_ledger(actor, oauth_ctx, work).await;
        record_span_outcome(&span, &result);
        result
    }

    /// Execute the prepared tool handler with explicit cooperative cancellation.
    ///
    /// Unlike [`Self::finish`], when `cancel` fires this method explicitly
    /// aborts and awaits any spawned handler task (even when a policy
    /// reservation is held) so in-process work and child processes genuinely
    /// unwind and stop, finalizes the reserved or new `tool_calls` row with
    /// outcome `"cancelled"`, and returns `None`.
    pub async fn finish_cancellable(
        self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Option<UaResult<Value>> {
        let Self {
            hub,
            caller,
            actor,
            def,
            name,
            args,
            resolved_profile,
            mut reservation,
            routed,
            routed_def,
            gate_ctx,
            page,
            full_output,
            span,
            permit,
        } = self;

        let actor_for_work = actor.clone();
        let work = async {
            let started_at = ua_core::time::now();
            let clock = std::time::Instant::now();
            let rec = Recorded { tool: &name, action_tool: routed.as_deref() };

            if cancel.is_cancelled() {
                record_call_outcome(
                    &hub,
                    &caller,
                    rec,
                    started_at,
                    clock.elapsed(),
                    "cancelled",
                    &mut reservation,
                    false,
                )
                .await;
                return None;
            }

            let ctx = ToolCtx {
                hub: hub.clone(),
                caller: caller.clone(),
                resolved_profile: Some(resolved_profile),
            };
            let my_depth = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let my_scope = CancelScope { token: cancel.clone(), cooperative_depth: my_depth.clone() };

            let maybe_result = if reservation.id().is_some() {
                let depth = current_call_depth();
                let scope = SpawnedCallScope::capture_with_cancel(Some(my_scope));
                let actor_owned = actor_for_work;
                reservation.transfer_to_work();
                let handler_fut =
                    REGISTRY_GATE_CTX.scope(gate_ctx, CALL_DEPTH.scope(depth + 1, (def.handler)(ctx, args)));
                let mut handle =
                    tokio::spawn(scope.run(actor_owned, handler_fut).instrument(tracing::Span::current()));
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        if my_depth.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                            match tokio::time::timeout(NESTED_CANCEL_GRACE, &mut handle).await {
                                Ok(Ok(Err(e))) if is_cancelled_err(&e) => None,
                                Ok(Ok(res)) => Some(res),
                                Ok(Err(e)) => Some(Err(UaError::internal(format!("tool call task failed: {e}")))),
                                Err(_elapsed) => {
                                    handle.abort();
                                    match handle.await {
                                        Ok(Err(e)) if is_cancelled_err(&e) => None,
                                        Ok(res) => Some(res),
                                        Err(_) => None,
                                    }
                                }
                            }
                        } else {
                            handle.abort();
                            // Await the aborted task so its future drops completely
                            // (e.g., killing child processes via kill_on_drop)
                            // before returning control to the caller. If the
                            // handler had already finished before abort took
                            // effect, preserve and record its real result.
                            match handle.await {
                                Ok(Err(e)) if is_cancelled_err(&e) => None,
                                Ok(res) => Some(res),
                                Err(_) => None,
                            }
                        }
                    }
                    joined = &mut handle => {
                        match joined {
                            Ok(Err(e)) if is_cancelled_err(&e) && cancel.is_cancelled() => None,
                            Ok(res) => Some(res),
                            Err(e) => Some(Err(UaError::internal(format!("tool call task failed: {e}")))),
                        }
                    }
                };
                match outcome {
                    None => {
                        record_call_outcome(
                            &hub,
                            &caller,
                            rec,
                            started_at,
                            clock.elapsed(),
                            "cancelled",
                            &mut reservation,
                            false,
                        )
                        .await;
                        None
                    }
                    Some(result) => {
                        if let Err(UaError::ApprovalRequired { tool, approval_id }) = &result {
                            crate::approvals::notify_pending(
                                &hub,
                                caller.org_id.as_str(),
                                tool,
                                *approval_id,
                            )
                            .await;
                            release_reservation(&mut reservation).await;
                            return Some(result);
                        }
                        record_call(
                            &hub,
                            &caller,
                            rec,
                            started_at,
                            clock.elapsed(),
                            &result,
                            &mut reservation,
                            false,
                        )
                        .await;
                        Some(result)
                    }
                }
            } else {
                let depth = current_call_depth();
                let mut handler_fut = Box::pin(CANCEL_SCOPE.scope(
                    Some(my_scope),
                    REGISTRY_GATE_CTX.scope(gate_ctx, scope_handler_call(depth, (def.handler)(ctx, args))),
                ));
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        if my_depth.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                            match tokio::time::timeout(NESTED_CANCEL_GRACE, &mut handler_fut).await {
                                Ok(Err(e)) if is_cancelled_err(&e) => None,
                                Ok(res) => Some(res),
                                Err(_elapsed) => None,
                            }
                        } else {
                            None
                        }
                    }
                    res = &mut handler_fut => match res {
                        Err(e) if is_cancelled_err(&e) && cancel.is_cancelled() => None,
                        other => Some(other),
                    },
                };
                drop(handler_fut);
                match outcome {
                    None => {
                        record_call_outcome(
                            &hub,
                            &caller,
                            rec,
                            started_at,
                            clock.elapsed(),
                            "cancelled",
                            &mut reservation,
                            false,
                        )
                        .await;
                        None
                    }
                    Some(result) => {
                        if let Err(UaError::ApprovalRequired { tool, approval_id }) = &result {
                            crate::approvals::notify_pending(
                                &hub,
                                caller.org_id.as_str(),
                                tool,
                                *approval_id,
                            )
                            .await;
                            return Some(result);
                        }
                        match (&result, page) {
                            (Ok(_), true) => {}
                            (Err(e), true) => {
                                let _ = PAGE_READS.try_with(|s| {
                                    s.first_failure
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get_or_insert(e.code().to_string());
                                });
                                record_call(
                                    &hub,
                                    &caller,
                                    rec,
                                    started_at,
                                    clock.elapsed(),
                                    &result,
                                    &mut reservation,
                                    true,
                                )
                                .await;
                            }
                            _ => {
                                record_call(
                                    &hub,
                                    &caller,
                                    rec,
                                    started_at,
                                    clock.elapsed(),
                                    &result,
                                    &mut reservation,
                                    false,
                                )
                                .await
                            }
                        }
                        Some(result)
                    }
                }
            };

            match maybe_result {
                Some(Ok(value)) if !full_output => {
                    Some(Ok(crate::families::workspace::outputs::maybe_spill_result(
                        &hub,
                        &caller,
                        &def,
                        routed_def.as_ref(),
                        value,
                    )
                    .await))
                }
                other => other,
            }
        };

        let oauth_ctx = match approvals::oauth_context_for_caller(&caller) {
            Ok(ctx) => ctx,
            Err(e) => return Some(Err(e)),
        };
        let work = permitted(permit.as_ref(), work.instrument(span.clone()));
        let result = scope_caller_ledger(actor, oauth_ctx, work).await;
        match &result {
            Some(res) => record_span_outcome(&span, res),
            None => record_span_cancelled(&span),
        }
        result
    }
}

/// Result of resolving a caller's effective profile and policy overlay
/// (`docs/profiles.md` §5, task `#2743`). Shared by [`Registry::visible_to`],
/// [`Registry::call`], and `ua-server/src/events.rs` so tool listing and
/// admission always agree and fail closed together.
pub enum EffectiveProfile {
    PolicyUnavailable(String),
    UnknownProfile(String),
    Resolved {
        caller: Caller,
        resolved: Arc<ua_core::ResolvedProfile>,
        loaded_policy: Option<Arc<policy::Policy>>,
    },
}

/// Resolve `caller`'s effective profile against a preloaded `catalog` for
/// `caller.org_id` (zero SQLite reads; guarantees a single consistent catalog
/// snapshot across an admission or listing).
pub fn resolve_effective_with_catalog(
    hub: &Hub,
    caller: &Caller,
    catalog: &ua_core::ProfileCatalog,
) -> EffectiveProfile {
    let loaded = hub.cfg().policy_file.as_deref().map(policy::load);
    let loaded_policy = match loaded {
        None => None,
        Some(Ok(p)) => Some(p),
        Some(Err(reason)) => return EffectiveProfile::PolicyUnavailable(reason),
    };
    let Some(caller_res) = catalog.resolve_for_org(&caller.org_id, &caller.profile) else {
        return EffectiveProfile::UnknownProfile(format!(
            "profile {} is not defined in this hub's profile catalog",
            caller.profile
        ));
    };
    let mut eff_caller = caller.clone();
    let mut eff_resolved = caller_res.clone();

    // Task `#3457` (Option A): verified non-default person browser sessions
    // whose live role is in `approval_roles` (without widening to
    // `LEAD_EXTRA_TOOLS`) get ephemeral `approval_resolve` only. Always reads
    // the precomputed `UiSessionFence` with zero DB queries: a missing fence
    // answers false (never falls back to DB), spawned calls strip the flag,
    // and session credentials (`grant`) and OAuth callers (`caller.oauth`) are
    // always excluded.
    if caller.enforce_profile
        && ua_org::authz::person(caller)
        && caller.org_id != ua_core::DEFAULT_ORG
        && caller.oauth.is_none()
        && crate::grant::current().is_none()
        && !eff_resolved.allows_tool("approval_resolve")
        && let Some((ua_core::PrincipalKind::User, user_id)) = caller.principal()
        && crate::people::current_ui_session().is_some_and(|fence| {
            fence.narrow_approval_resolve && fence.org_id == caller.org_id && fence.user_id == user_id
        })
    {
        eff_resolved = eff_resolved.with_extra_tool("approval_resolve");
    }

    if caller.enforce_profile
        && ua_org::authz::agent(caller)
        && let Some(ref p) = loaded_policy
    {
        let code_default =
            crate::sessions::default_profile_with_catalog(hub.cfg(), catalog, &caller.org_id, &caller.label);
        let overlay_res = policy::overlay_profile(catalog, &caller.org_id, p, &caller.label, &code_default);
        match overlay_res {
            Err(reason) => return EffectiveProfile::UnknownProfile(reason),
            Ok(Some(overlay_id)) => {
                if let Some(overlay_resolved) = catalog.resolve_for_org(&caller.org_id, &overlay_id) {
                    let universe = catalog.universe();
                    if overlay_resolved.is_subset_of(&eff_resolved, universe) {
                        eff_caller = eff_caller.with_profile(overlay_id);
                        eff_resolved = overlay_resolved.clone();
                    } else if !eff_resolved.is_subset_of(overlay_resolved, universe) {
                        // Incomparable subsets of `code_default`: intersect so
                        // neither ceiling can widen the other.
                        eff_resolved = eff_resolved.intersect(overlay_resolved, universe);
                    }
                }
            }
            Ok(None) => {}
        }
    }

    EffectiveProfile::Resolved { caller: eff_caller, resolved: Arc::new(eff_resolved), loaded_policy }
}

/// Resolve `caller`'s effective profile in `hub`'s live catalog for `caller.org_id`,
/// applying any narrowing `policy.profile_defaults` overlay (with capability
/// intersection when an activated profile and overlay are incomparable subsets
/// of the identity's default). Fails closed if the org catalog cannot be loaded.
pub fn resolve_effective(hub: &Hub, caller: &Caller) -> EffectiveProfile {
    let catalog_res = hub.org_profile_catalog(&caller.org_id);
    let catalog = match catalog_res {
        Ok(c) => c,
        Err(err) => {
            return EffectiveProfile::UnknownProfile(format!(
                "organization profile catalog unavailable: {err}"
            ));
        }
    };
    resolve_effective_with_catalog(hub, caller, &catalog)
}

impl Registry {
    pub fn add(&mut self, def: ToolDef) {
        if self.tools.insert(def.name, def.clone()).is_some() {
            panic!("tool {} registered twice", def.name);
        }
    }

    pub fn get(&self, name: &str) -> Option<&ToolDef> {
        self.tools.get(name)
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Every tool, unfiltered.
    pub fn all(&self) -> impl Iterator<Item = &ToolDef> {
        self.tools.values()
    }

    /// The tools `caller` can see. Profile filtering applies only when the
    /// caller's session enforces it; legacy aliases are then hidden too. A
    /// session-credential request sees only its grant's tools. Uses the same
    /// effective-profile and policy-overlay resolution as [`Registry::call`]
    /// so `list_tools` and `call_tool` always agree (`docs/profiles.md` §5).
    pub fn visible_to<'a>(&'a self, hub: &'a Hub, caller: &'a Caller) -> Vec<&'a ToolDef> {
        let grant = crate::grant::current();
        if grant.is_none() && caller.profile.is_acp_session() {
            return Vec::new();
        }
        let Ok(org_catalog) = hub.org_profile_catalog(&caller.org_id) else {
            return Vec::new();
        };
        let resolved = resolve_effective_with_catalog(hub, caller, &org_catalog);
        let (eff_caller, eff_resolved) = match resolved {
            EffectiveProfile::Resolved { caller: c, resolved: r, .. } => (c, r),
            EffectiveProfile::PolicyUnavailable(_) | EffectiveProfile::UnknownProfile(_) => {
                return Vec::new();
            }
        };
        let grant_effective = if grant.is_some() {
            crate::sessions::effective_resolved_profile_with_catalog(
                hub.cfg(),
                &org_catalog,
                &caller.org_id,
                &caller.label,
            )
        } else {
            None
        };
        self.tools
            .values()
            .filter(|t| {
                grant.as_ref().is_none_or(|g| g.allows_tool(t.name))
                    && (!eff_caller.enforce_profile
                        || (eff_resolved.allows_tool(t.name) && !ua_core::Profile::is_legacy_alias(t.name))
                        || (grant_admits(grant.as_deref(), t.name)
                            && grant_effective.as_ref().is_some_and(|p| p.allows_tool(t.name))))
            })
            .collect()
    }

    /// The governed call path. See the crate docs for the order of checks.
    ///
    /// The caller's verified principal is scoped over the call's own task
    /// (`ua_store::ledger::scope_actor`, slice I7e): every ledger event
    /// written in the same task under the caller's own label carries it as
    /// `actor`. A task the call spawns does not inherit the scope, and its
    /// events carry none.
    pub async fn call(&self, hub: &Hub, caller: &Caller, name: &str, args: Value) -> UaResult<Value> {
        let deferred = self.start_deferred(hub, caller, name, args).await?;
        deferred.finish().await
    }

    /// Stateless typed argument check for `name` (after stripping any valid
    /// generic `full_output` presentation flag). Does not run admission,
    /// policy checks, or approval gating.
    pub fn check_tool_args(&self, name: &str, args: &Value) -> UaResult<()> {
        let Some(def) = self.tools.get(name) else {
            return Err(crate::routes::missing_tool(name));
        };
        let mut cloned = args.clone();
        let _ = extract_full_output(def, &mut cloned)?;
        def.check_args(&cloned)
    }

    /// Run admission, pre-gate checks, typed argument validation, and any
    /// pre-execution registry approval gate (`approvals::gate`) without yet
    /// invoking the tool handler.
    ///
    /// Used by the MCP `2026-07-28` tasks extension bridge (`McpTaskBridge`,
    /// task `#3412`) so approval gates and admission refusals run *before*
    /// allocating an `mcp_tasks` slot or spawning background work, while
    /// preserving exact one-shot pass consumption and policy reservations.
    pub async fn start_deferred(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: Value,
    ) -> UaResult<DeferredCall> {
        let actor = ua_store::ledger::LedgerActor::of(caller);
        let oauth_ctx = approvals::oauth_context_for_caller(caller)?;
        let Some(def) = self.tools.get(name).cloned() else {
            return Err(crate::routes::missing_tool(name));
        };
        let span = tool_call_span(&def, caller);
        let prepared = scope_caller_ledger(
            actor.clone(),
            oauth_ctx,
            self.prepare_call(hub, caller, actor, def, name, args, span.clone()).instrument(span.clone()),
        )
        .await;
        match prepared {
            Ok(deferred) => Ok(deferred),
            Err(err) => {
                let err_res: UaResult<Value> = Err(err);
                record_span_outcome(&span, &err_res);
                err_res.map(|_| unreachable!())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_call(
        &self,
        hub: &Hub,
        caller: &Caller,
        actor: Option<ua_store::ledger::LedgerActor>,
        def: ToolDef,
        name: &str,
        mut args: Value,
        span: tracing::Span,
    ) -> UaResult<DeferredCall> {
        // Strip the presentation flag before `admit` so route resolution and
        // approval payloads never carry it (a retry with `full_output` toggled
        // matches the same one-time approval). Defer an invalid-type error
        // until after `admit` so org/profile/grant/policy refusals run first.
        let full_output_res = extract_full_output(&def, &mut args);
        let admitted = self.admit(hub, caller, name, args, true, Some(&span)).await?;
        let permit = admitted.permit.clone();
        permitted(
            permit.as_ref(),
            self.prepare_admitted(hub, actor, def, name, admitted, full_output_res, span),
        )
        .await
    }

    /// The rest of [`Registry::prepare_call`], run holding the call's permit.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_admitted(
        &self,
        hub: &Hub,
        actor: Option<ua_store::ledger::LedgerActor>,
        def: ToolDef,
        name: &str,
        admitted: Admitted,
        full_output_res: UaResult<bool>,
        span: tracing::Span,
    ) -> UaResult<DeferredCall> {
        let Admitted {
            caller,
            resolved_profile,
            args,
            policy_gated,
            policy_rule,
            mut reservation,
            route,
            route_policy_gated,
            permit,
        } = admitted;
        let routed = route.as_ref().and_then(Route::recorded);
        if let Some(act) = routed.as_deref() {
            span.record("ua.tool.action", act);
        }
        let full_output = match full_output_res {
            Ok(b) => b,
            Err(e) => {
                let result: UaResult<Value> = Err(e);
                let rec = Recorded { tool: name, action_tool: routed.as_deref() };
                record_call(
                    hub,
                    &caller,
                    rec,
                    ua_core::time::now(),
                    std::time::Duration::ZERO,
                    &result,
                    &mut reservation,
                    false,
                )
                .await;
                return result.map(|_| unreachable!());
            }
        };

        // A refusal the tool decides on the caller and arguments alone comes
        // before any approval is parked, and is recorded as the call's failure.
        if let Err(e) = pre_gate_check(self, hub.cfg(), &def, route.as_ref(), &caller, &args) {
            let result: UaResult<Value> = Err(e);
            let rec = Recorded { tool: name, action_tool: routed.as_deref() };
            let started_at = ua_core::time::now();
            record_call(
                hub,
                &caller,
                rec,
                started_at,
                std::time::Duration::ZERO,
                &result,
                &mut reservation,
                false,
            )
            .await;
            return result.map(|_| unreachable!());
        }

        let plan =
            self.gate_plan(hub.cfg(), &def, name, &args, policy_gated, route.as_ref(), route_policy_gated);
        span.record("ua.approval.gated", plan.gated);
        let page = skip_eligible(&def, &args, plan.gated, reservation.id());
        // Every call (gated or ungated, direct or deferred) must deserialize
        // into the tool's typed arguments before parking/consuming an approval
        // or allocating an async MCP task slot.
        if let Err(e) = def.check_args(&args) {
            if page {
                let _ = PAGE_READS.try_with(|s| {
                    s.first_failure
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get_or_insert(e.code().to_string());
                });
            }
            let result: UaResult<Value> = Err(e);
            let rec = Recorded { tool: name, action_tool: routed.as_deref() };
            record_call(
                hub,
                &caller,
                rec,
                ua_core::time::now(),
                std::time::Duration::ZERO,
                &result,
                &mut reservation,
                page,
            )
            .await;
            return result.map(|_| unreachable!());
        }
        if let Some(bind) = &plan.bind {
            let standalone =
                route.as_ref().and_then(|r| r.standalone().and_then(|s| self.tools.get(s)).zip(Some(r)));
            if let Some((d, r)) = standalone
                && let Err(e) = d.check_args(&r.args)
            {
                let result: UaResult<Value> = Err(e);
                let rec = Recorded { tool: name, action_tool: routed.as_deref() };
                record_call(
                    hub,
                    &caller,
                    rec,
                    ua_core::time::now(),
                    std::time::Duration::ZERO,
                    &result,
                    &mut reservation,
                    false,
                )
                .await;
                return result.map(|_| unreachable!());
            }
            let gate_args = match bind.payload(hub.cfg()) {
                Ok(p) => p,
                Err(e) => {
                    release_reservation(&mut reservation).await;
                    return Err(e);
                }
            };
            let gate_tool = bind.name.clone();
            let via = (gate_tool != name).then(|| name.to_string());
            let reusable_allowed = bind.reusable_eligible();
            let session_anchor = reusable_allowed.then(approvals::current_verified_session_anchor).flatten();
            let admission_digest = reservation.policy_snapshot().map(|s| s.digest.clone());
            let (h, c, n, a, p_rule) =
                (hub.clone(), caller.clone(), gate_tool.clone(), gate_args, policy_rule.clone());
            let (outcome, policy_changed) = match hub
                .db()
                .write_async(move |tx| {
                    approvals::gate_via_with_policy_detail(
                        tx,
                        h.cfg(),
                        &c,
                        &n,
                        &a,
                        via.as_deref(),
                        reusable_allowed,
                        session_anchor.as_deref(),
                        p_rule.as_deref(),
                        admission_digest.as_deref(),
                    )
                })
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    release_reservation(&mut reservation).await;
                    return Err(e);
                }
            };
            if let Some(pc) = policy_changed {
                span.record("ua.approval.outcome", "policy_changed");
                span.record("ua.approval.id", pc.approval_id);
                release_reservation(&mut reservation).await;
                crate::approvals::notify_pending(hub, caller.org_id.as_str(), &gate_tool, pc.approval_id)
                    .await;
                let err = pc.into_error();
                record_decision_routed(hub, &caller, name, routed.as_deref(), &err, "").await;
                return Err(err);
            }
            match outcome {
                GateOutcome::Pass { approval_id } => {
                    span.record("ua.approval.outcome", "pass");
                    span.record("ua.approval.id", approval_id);
                }
                GateOutcome::Pending { approval_id } => {
                    span.record("ua.approval.outcome", "pending");
                    span.record("ua.approval.id", approval_id);
                    // A parked call has not run; it does not count against limits.
                    release_reservation(&mut reservation).await;
                    crate::approvals::notify_pending(hub, caller.org_id.as_str(), &gate_tool, approval_id)
                        .await;
                    return Err(UaError::ApprovalRequired { tool: gate_tool, approval_id });
                }
                GateOutcome::Denied { approval_id, reason } => {
                    span.record("ua.approval.outcome", "denied");
                    span.record("ua.approval.id", approval_id);
                    let err = UaError::denied(
                        "approval_denied",
                        format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
                    );
                    record_decision_routed(hub, &caller, name, routed.as_deref(), &err, "").await;
                    release_reservation(&mut reservation).await;
                    return Err(err);
                }
            }
        }

        span.record("ua.tool.page_skip", page);
        let routed_def = route.as_ref().and_then(|r| r.standalone()).and_then(|s| self.tools.get(s)).cloned();
        let gate_ctx = RegistryGateContext {
            gated: plan.gated,
            policy_rule,
            admission_policy_digest: reservation.policy_snapshot().map(|s| s.digest.clone()),
        };
        Ok(DeferredCall {
            hub: hub.clone(),
            caller,
            actor,
            def,
            name: name.to_string(),
            args,
            resolved_profile,
            reservation,
            routed,
            routed_def,
            gate_ctx,
            page,
            full_output,
            span,
            permit,
        })
    }

    /// Which approval, if any, a call that passed [`Registry::admit`] must
    /// hold. The consolidated tool's own gates (its `always_gated` flag, a
    /// policy `require_approval` on its name, `approval_tools`) apply as
    /// always. For a routed call the gates of the action's own name apply
    /// too: the standalone tool's `always_gated` flag, a policy rule and an
    /// `approval_tools` entry for it (or for `tool:action`). When both
    /// apply, one approval covers the call, bound as a direct call of the
    /// standalone tool would bind it, so a human approves the action itself
    /// whichever door reached it and is asked once.
    #[allow(clippy::too_many_arguments)]
    fn gate_plan<'a>(
        &'a self,
        cfg: &ua_core::Config,
        def: &'a ToolDef,
        name: &str,
        args: &'a Value,
        policy_gated: bool,
        route: Option<&'a Route>,
        route_policy_gated: bool,
    ) -> GatePlan<'a> {
        if def.never_gated {
            return GatePlan { gated: false, bind: None };
        }
        let listed = |t: &str| crate::routes::listed(cfg, t);
        let door_gated = def.always_gated || policy_gated || listed(name);
        let mut key_gated = false;
        let mut bind = None;
        if let Some(r) = route
            && let Some(key) = r.gate_name()
        {
            let standalone = r.standalone().and_then(|s| self.tools.get(s));
            key_gated = route_policy_gated || listed(&key) || standalone.is_some_and(|d| d.always_gated);
            // The standalone tool's handler may gate itself, as on a direct
            // call; an own key follows the consolidated tool's flags.
            let (bdef, bargs) = match standalone {
                Some(d) => (d, &r.args),
                None => (def, args),
            };
            // An own action whose handler always asks a human itself takes
            // that one approval only.
            if key_gated && !bdef.handler_gates(bargs) && !r.handler_gated() {
                bind = Some(Bind {
                    name: key,
                    def: bdef,
                    args: bargs,
                    policy_gated: policy_gated || route_policy_gated,
                });
            }
        }
        if bind.is_none() && door_gated && !def.handler_gates(args) {
            bind = Some(Bind {
                name: name.to_string(),
                def,
                args,
                policy_gated: policy_gated || route_policy_gated,
            });
        }
        GatePlan { gated: door_gated || key_gated, bind }
    }

    /// What an approval requested ahead of a call (`POST
    /// /api/approvals/request`) may bind: the same grant, profile, policy
    /// and prod-action checks as [`Registry::call`], then the tool and
    /// payload the call's own gate would bind (the `gate_payload`
    /// projection, so a secret value is never parked; for a routed call,
    /// the standalone tool's name and payload, see [`crate::routes`]).
    /// Nothing runs and no call is reserved.
    ///
    /// A tool that evaluates its gate in its handler binds values only the
    /// handler resolves, so it cannot be requested ahead and answers
    /// [`ApprovalRequest::GatesInHandler`]; a call no rule gates answers
    /// [`ApprovalRequest::NotGated`].
    pub async fn approval_request(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: Value,
    ) -> UaResult<ApprovalRequest> {
        self.approval_request_held(hub, caller, name, args).await.map(|(found, _)| found)
    }

    /// [`Registry::approval_request`], with the organization's slot it took
    /// (`None` when limits are off). Filing the approval is the caller's own
    /// write: run it inside [`ua_store::hold::scope`] with this permit.
    pub async fn approval_request_held(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: Value,
    ) -> UaResult<(ApprovalRequest, Option<Arc<Permit>>)> {
        let _ = approvals::require_oauth_grant_digest(caller)?;
        let Some(def) = self.tools.get(name) else {
            return Err(UaError::not_found(format!("unknown tool {name:?}")));
        };
        // Filing a request is itself a write (a row in the approvals queue
        // and a notice to whoever must act), whatever the requested tool
        // does: an auditor's session is refused `role_read_only` here even
        // for a read-only tool, rather than by a rule that depends on the
        // requested tool's own classification (slice M2c).
        require_caller_org(hub, caller, false).await?;
        let Admitted { args, policy_gated, route, route_policy_gated, permit, .. } =
            self.admit(hub, caller, name, args, false, None).await?;
        pre_gate_check(self, hub.cfg(), def, route.as_ref(), caller, &args)?;
        let plan =
            self.gate_plan(hub.cfg(), def, name, &args, policy_gated, route.as_ref(), route_policy_gated);
        if !plan.gated {
            if def.gates_in_handler {
                return Ok((ApprovalRequest::GatesInHandler, permit));
            }
            return Ok((ApprovalRequest::NotGated, permit));
        }
        let standalone =
            route.as_ref().and_then(|r| r.standalone().and_then(|s| self.tools.get(s)).zip(Some(r)));
        // An own `tool:action` key the registry binds is requestable: it is
        // exactly what the call parks first. Otherwise a handler that may
        // gate decides on values only it resolves.
        let own_bind = route.as_ref().zip(plan.bind.as_ref()).is_some_and(|(r, b)| {
            r.target == crate::routes::Target::Own && r.gate_name().as_deref() == Some(b.name.as_str())
        });
        if !own_bind
            && (def.handler_decides(&args) || standalone.is_some_and(|(d, r)| d.handler_decides(&r.args)))
        {
            return Ok((ApprovalRequest::GatesInHandler, permit));
        }
        // The arguments must be a call the tool would accept: what a human
        // approves is exactly what can run.
        def.check_args(&args)?;
        if let Some((d, r)) = standalone {
            d.check_args(&r.args)?;
        }
        let Some(bind) = plan.bind else { return Ok((ApprovalRequest::GatesInHandler, permit)) };
        let payload = ApprovalRequest::Payload {
            tool: bind.name.clone(),
            payload: bind.payload(hub.cfg())?,
            reusable_eligible: bind.reusable_eligible(),
        };
        Ok((payload, permit))
    }

    /// Run a read-only repository query `run` under `name`'s full registry
    /// governance: org status, hub-internal grant, session-credential grant,
    /// policy profile overlay, profile allow-list, policy rules (including
    /// argument-sensitive threshold rules, rate limits, and cooldowns),
    /// argument schema validation, approval-gate refusal (`approval_required`
    /// if policy or `approval_tools` gates `name`), and `tool_calls` recording
    /// (honoring `page_reads`/`page_view` skip rules when no policy file is
    /// loaded).
    ///
    /// Callers must pass truthful `args` reflecting the actual query bounds
    /// (for example `limit` and `task_id`) so threshold and grant rules
    /// evaluate against real inputs and fail closed if a required field is
    /// absent or breached.
    pub async fn run_read<T, F, Fut>(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &'static str,
        args: Value,
        run: F,
    ) -> UaResult<T>
    where
        F: FnOnce(Caller, Value) -> Fut,
        Fut: std::future::Future<Output = UaResult<T>>,
    {
        let Some(def) = self.tools.get(name) else {
            return Err(UaError::not_found(format!("unknown tool {name:?}")));
        };
        if !def.read_only {
            return Err(UaError::internal(format!("run_read only admits read-only tools, not {name:?}")));
        }
        let span = tool_call_span(def, caller);
        let span_inner = span.clone();
        let admitted = self.admit(hub, caller, name, args, true, Some(&span)).instrument(span.clone()).await;
        let admitted = match admitted {
            Ok(a) => a,
            Err(e) => {
                let result = Err(e);
                record_span_outcome(&span, &result);
                return result;
            }
        };
        let permit = admitted.permit.clone();
        let read = async move {
            let Admitted { caller, args, policy_gated, mut reservation, route, route_policy_gated, .. } =
                admitted;
            let routed = route.as_ref().and_then(Route::recorded);
            if let Some(act) = routed.as_deref() {
                span_inner.record("ua.tool.action", act);
            }
            if let Err(e) = pre_gate_check(self, hub.cfg(), def, route.as_ref(), &caller, &args) {
                let result: UaResult<T> = Err(e);
                let rec = Recorded { tool: name, action_tool: routed.as_deref() };
                record_call(
                    hub,
                    &caller,
                    rec,
                    ua_core::time::now(),
                    std::time::Duration::ZERO,
                    &result,
                    &mut reservation,
                    false,
                )
                .await;
                return result;
            }
            let plan =
                self.gate_plan(hub.cfg(), def, name, &args, policy_gated, route.as_ref(), route_policy_gated);
            span_inner.record("ua.approval.gated", plan.gated);
            if plan.gated {
                let err = UaError::denied(
                    "approval_required",
                    format!("tool {name} requires approval; call {name} directly"),
                );
                record_decision_routed(hub, &caller, name, routed.as_deref(), &err, "").await;
                release_reservation(&mut reservation).await;
                return Err(err);
            }
            if let Err(e) = def.check_args(&args) {
                let result: UaResult<T> = Err(e);
                let rec = Recorded { tool: name, action_tool: routed.as_deref() };
                record_call(
                    hub,
                    &caller,
                    rec,
                    ua_core::time::now(),
                    std::time::Duration::ZERO,
                    &result,
                    &mut reservation,
                    false,
                )
                .await;
                return result;
            }
            let page = skip_eligible(def, &args, plan.gated, reservation.id());
            span_inner.record("ua.tool.page_skip", page);
            let started_at = ua_core::time::now();
            let clock = std::time::Instant::now();
            let result = run(caller.clone(), args).await;
            let rec = Recorded { tool: name, action_tool: routed.as_deref() };
            match (&result, page) {
                (Ok(_), true) => {}
                (Err(e), true) => {
                    let _ = PAGE_READS.try_with(|s| {
                        s.first_failure
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .get_or_insert(e.code().to_string());
                    });
                    record_call(
                        hub,
                        &caller,
                        rec,
                        started_at,
                        clock.elapsed(),
                        &result,
                        &mut reservation,
                        true,
                    )
                    .await;
                }
                _ => {
                    record_call(
                        hub,
                        &caller,
                        rec,
                        started_at,
                        clock.elapsed(),
                        &result,
                        &mut reservation,
                        false,
                    )
                    .await
                }
            }
            result
        };
        let result = permitted(permit.as_ref(), read.instrument(span.clone())).await;
        record_span_outcome(&span, &result);
        result
    }

    /// Take the budget of one request of `caller`'s organization, for an
    /// adapter that does work of its own before a call or makes several
    /// (after authentication, before anything expensive). Keep the permit
    /// until the work ends: inside [`ua_store::hold::scope`] with it, every
    /// call it covers rides on it and is not charged again. An adapter that
    /// makes one plain [`Registry::call`] needs nothing: the call takes the
    /// same permit itself.
    ///
    /// The organization is checked first, exactly as a call checks it, so one
    /// that is unknown or suspended never gets a budget. Refuses with
    /// [`crate::org_limits::ORGANIZATION_LIMITED`] or
    /// [`crate::org_limits::ORGANIZATION_LIMITS_UNAVAILABLE`], with nothing
    /// written.
    ///
    /// `Ok(None)` when limits are off, for the hub itself, and for a call
    /// that is an exempt control or names no tool (the call itself then
    /// answers, uncharged).
    pub async fn org_permit(
        &self,
        hub: &Hub,
        caller: &Caller,
        spend: Spend<'_>,
    ) -> UaResult<Option<Arc<Permit>>> {
        let limits = hub.org_limits();
        if matches!(limits, Limits::Off) || admission::hub_internal(caller) {
            return Ok(None);
        }
        let (operation, work, read_only) = match spend {
            // Whether an auditor may write is each call's to refuse.
            Spend::Work { operation, work } => (operation.to_string(), work, true),
            Spend::Call { name, args } => {
                let Some(def) = self.tools.get(name) else { return Ok(None) };
                match admission::classify(self, name, args) {
                    (_, Admission::Control) => return Ok(None),
                    (operation, Admission::Charged(work)) => (operation, work, def.read_only),
                }
            }
        };
        require_caller_org(hub, caller, read_only).await?;
        admission::acquire(&limits, caller, &operation, work)
    }

    /// The permit of a call about to be admitted. With `filing`, the call is
    /// not made but an approval for it is filed, which is a write even for a
    /// call that only reads. An exempt control takes no permit either way:
    /// asking for one must work with every budget spent, and the caps on open
    /// and hourly requests bound what is filed.
    fn call_permit(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: &Value,
        filing: bool,
    ) -> UaResult<Option<Arc<Permit>>> {
        let limits = hub.org_limits();
        if matches!(limits, Limits::Off) {
            return Ok(None);
        }
        match admission::classify(self, name, args) {
            (_, Admission::Control) => Ok(None),
            (operation, Admission::Charged(work)) => {
                let work = if filing { Work::Write } else { work };
                admission::acquire(&limits, caller, &operation, work)
            }
        }
    }

    /// Every check before the approval gate: the session grant, the profile
    /// (after a policy overlay), the policy rules and, for an always-gated
    /// tool, the prod-action identity check. With `reserve`, the policy
    /// verdict and a `tool_calls` reservation are taken in one write
    /// transaction; without, the policy is evaluated on a read.
    ///
    /// A call of a tool that dispatches on an `action` is resolved with
    /// [`crate::routes::route`] after the grant: the profile, the policy
    /// rules and the prod-action check then also apply under the action's
    /// own name (see [`Route::gate_name`]), on the action's arguments.
    async fn admit(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: Value,
        reserve: bool,
        span: Option<&tracing::Span>,
    ) -> UaResult<Admitted> {
        let Some(def) = self.tools.get(name) else {
            return Err(UaError::not_found(format!("unknown tool {name:?}")));
        };
        if let Err(err) = require_caller_org(hub, caller, def.read_only).await {
            if let Some(span) = span {
                span.record("ua.org.id", caller.org_id.as_str());
            }
            return Err(err);
        }
        if let Some(span) = span {
            span.record("ua.org.id", caller.org_id.as_str());
        }
        // The organization's budget, before anything is read, evaluated or
        // written for this call. A refusal leaves no row and no event. A call
        // the profile or policy refuses further down has spent its request:
        // refusing it is work, and only its slot comes back.
        let permit = self.call_permit(hub, caller, name, &args, !reserve)?;
        permitted(permit.as_ref(), self.admit_held(hub, caller, name, args, reserve, span, permit.clone()))
            .await
    }

    /// The rest of [`Registry::admit`], run holding the call's permit.
    #[allow(clippy::too_many_arguments)]
    async fn admit_held(
        &self,
        hub: &Hub,
        caller: &Caller,
        name: &str,
        args: Value,
        reserve: bool,
        span: Option<&tracing::Span>,
        permit: Option<Arc<Permit>>,
    ) -> UaResult<Admitted> {
        let Some(def) = self.tools.get(name) else {
            return Err(UaError::not_found(format!("unknown tool {name:?}")));
        };
        // A hub-internal identity with a narrow grant may make only the calls
        // the grant names, whatever its profile or enforce_profile say.
        if let Some(why) = crate::families::github::grant_refusal(caller, name, &args)
            .or_else(|| crate::families::steering::grant_refusal(caller, name, &args))
        {
            let err = UaError::denied("grant_denied", why);
            record_decision(hub, caller, name, &err).await;
            return Err(err);
        }
        // A session credential's grant is the outer limit: no profile,
        // policy or approval can widen it. The `acp-session` profile without
        // a grant (it can only be reached by misconfiguration) gets nothing.
        let args = match crate::grant::current() {
            Some(g) => match g.narrow(name, args) {
                Ok(a) => a,
                Err(err) => {
                    record_decision(hub, caller, name, &err).await;
                    return Err(err);
                }
            },
            None if caller.profile.is_acp_session() => {
                let err = UaError::denied(
                    "session_grant_required",
                    "the acp-session profile runs only under a verified session credential",
                );
                record_decision(hub, caller, name, &err).await;
                return Err(err);
            }
            None => args,
        };

        // Which action of a consolidated tool this is. An action the routing
        // table does not know never runs (refused after the profile check of
        // the tool itself, so a hidden tool reads as hidden).
        let route_res = crate::routes::route(name, &args);
        let routed = route_res.as_ref().ok().and_then(Option::as_ref).and_then(Route::recorded);
        let routed = routed.as_deref();

        // Load the organization's profile catalog once on the blocking pool so
        // this admission uses one consistent snapshot with zero async-worker blocking.
        let catalog_res = hub.org_profile_catalog_async(&caller.org_id).await;
        let org_catalog = match catalog_res {
            Ok(c) => c,
            Err(e) => {
                if let Some(span) = span {
                    span.record("ua.caller.profile", caller.profile.as_str());
                }
                let err = UaError::denied(
                    "profile_denied",
                    format!("organization profile catalog unavailable: {e}"),
                );
                record_decision_routed(hub, caller, name, routed, &err, "").await;
                return Err(err);
            }
        };

        // Shared effective-profile + policy-overlay resolution (same helper as
        // `Registry::visible_to` so listing and admission agree).
        let (caller, eff_resolved, loaded_policy) =
            match resolve_effective_with_catalog(hub, caller, &org_catalog) {
                EffectiveProfile::Resolved { caller, resolved, loaded_policy } => {
                    (caller, resolved, loaded_policy)
                }
                EffectiveProfile::UnknownProfile(msg) => {
                    if let Some(span) = span {
                        span.record("ua.caller.profile", caller.profile.as_str());
                    }
                    let err = UaError::denied("profile_denied", msg);
                    record_decision_routed(hub, caller, name, routed, &err, "").await;
                    return Err(err);
                }
                EffectiveProfile::PolicyUnavailable(reason) => {
                    if let Some(span) = span {
                        span.record("ua.caller.profile", caller.profile.as_str());
                    }
                    let err =
                        UaError::denied("policy_unavailable", format!("policy gate failed closed: {reason}"));
                    record_decision_routed(hub, caller, name, routed, &err, "").await;
                    return Err(err);
                }
            };
        if let Some(span) = span {
            span.record("ua.caller.profile", caller.profile.as_str());
        }

        if caller.enforce_profile {
            let granted = grant_admits(crate::grant::current().as_deref(), name)
                && crate::sessions::effective_resolved_profile_with_catalog(
                    hub.cfg(),
                    &org_catalog,
                    &caller.org_id,
                    &caller.label,
                )
                .is_some_and(|p| p.allows_tool(name));
            if !eff_resolved.allows_tool(name) && !granted {
                let err = UaError::denied(
                    "profile_denied",
                    format!("tool {name} is not available to profile {}", caller.profile),
                );
                record_decision_routed(hub, &caller, name, routed, &err, "").await;
                return Err(err);
            }
            if let Some(action) = profile_action(name, &args)
                && !eff_resolved.allows_action(name, action, org_catalog.universe())
            {
                let err = UaError::denied(
                    "action_denied",
                    format!("action {action} of {name} is not available to profile {}", caller.profile),
                );
                record_decision_routed(hub, &caller, name, routed, &err, "").await;
                return Err(err);
            }
        }
        let route = route_res?;
        if caller.enforce_profile {
            // The action runs a standalone tool's handler: the profile must
            // allow that tool too (or grant it as an action).
            if let Some(r) = &route
                && let Some(standalone) = r.standalone()
                && !eff_resolved.allows_routed(standalone)
            {
                let err = UaError::denied(
                    "profile_denied",
                    format!(
                        "action {} of {name} runs tool {standalone}, which is not available to profile {}",
                        r.action, caller.profile
                    ),
                );
                record_decision_routed(hub, &caller, name, routed, &err, "").await;
                return Err(err);
            }
        }

        let mut policy_gated = false;
        let mut route_policy_gated = false;
        let mut matched_policy_rule: Option<String> = None;
        let mut reservation = ReservationGuard::new(hub.clone(), caller.org_id.clone(), None);
        if let Some(p) = loaded_policy {
            // Evaluate and reserve the `tool_calls` row in one write
            // transaction. The single writer serializes concurrent calls,
            // so rate limits and cooldowns count calls still in flight.
            // A routed call is evaluated under its own name too, on the
            // action's arguments; either refusal refuses it.
            let (c, n, a) = (caller.clone(), name.to_string(), args.clone());
            let key = route.as_ref().and_then(|r| r.gate_name().map(|k| (k, r.args.clone())));
            let rec = routed.map(str::to_string);
            let policy_doc_sha = p.document_sha256.clone();
            let cfg_owned = hub.cfg().clone();
            let eval = move |conn: &rusqlite::Connection| {
                let (door, door_rule) = policy::evaluate_matched(conn, &p, &c, &n, &a, false)?;
                let (own, own_rule) = match &key {
                    Some((k, ka)) => policy::evaluate_matched(conn, &p, &c, k, ka, true)?,
                    None => (Verdict::Allow, None),
                };
                let rule = if matches!(door, Verdict::RequireApproval(_))
                    && !matches!(own, Verdict::RequireApproval(_))
                {
                    door_rule
                } else {
                    own_rule.or(door_rule)
                };
                Ok::<_, policy::Refusal>((door, own, rule))
            };
            let capture_exempt = crate::policy_binding::is_require_captured_admission_exempt(name, &args);
            let verdict = if reserve {
                // Construct `ReservationGuard` inside the blocking closure
                // immediately after `db.write` commits so that if the
                // caller cancels while the reserving write is in flight,
                // Tokio drops the detached task's return value on the
                // blocking thread and `ReservationGuard::drop` deletes the
                // committed `'running'` row instead of leaking it.
                let (c, n) = (caller.clone(), name.to_string());
                let hub_owned = hub.clone();
                let org_owned = caller.org_id.clone();
                let hold = ua_store::hold::current();
                ua_store::hold::spawn_blocking(move || {
                    #[cfg(test)]
                    notify_reserving_write_entered(&n);
                    let res = hub_owned.db().write(move |tx| {
                        let snap =
                            crate::policy_binding::resolve_for_loaded(tx, &cfg_owned, Some(&policy_doc_sha))?;
                        crate::policy_binding::observe_in_tx(tx, &snap)?;
                        if !capture_exempt
                            && let Err(err) =
                                crate::policy_binding::require_captured_if_configured(&cfg_owned, &snap)
                        {
                            return Ok(Err((policy::Refusal { error: err, rule: String::new() }, None)));
                        }
                        match eval(tx) {
                            Ok(v) => {
                                let id =
                                    reserve_call(tx, &c, &n, rec.as_deref(), Some(&snap), v.2.as_deref())?;
                                Ok(Ok((v, snap, id)))
                            }
                            Err(r) => Ok(Err((r, None))),
                        }
                    });
                    res.map(|inner| {
                        inner.map(|(v, snap, id)| {
                            let mut guard = ReservationGuard::new(hub_owned, org_owned, Some(id));
                            guard.set_policy(Some(snap), v.2.clone());
                            guard.hold = hold;
                            (v, guard)
                        })
                    })
                })
                .await
                .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))
                .and_then(|r| r)
            } else {
                let hub_empty = hub.clone();
                let org_empty = caller.org_id.clone();
                hub.db()
                    .read_async(move |c2| {
                        let snap =
                            crate::policy_binding::resolve_for_loaded(c2, &cfg_owned, Some(&policy_doc_sha))?;
                        if !capture_exempt
                            && let Err(err) =
                                crate::policy_binding::require_captured_if_configured(&cfg_owned, &snap)
                        {
                            return Ok(Err((
                                policy::Refusal { error: err, rule: String::new() },
                                Some(Box::new(snap)),
                            )));
                        }
                        Ok(match eval(c2) {
                            Ok(v) => {
                                let mut guard = ReservationGuard::new(hub_empty, org_empty, None);
                                guard.set_policy(Some(snap), v.2.clone());
                                Ok((v, guard))
                            }
                            Err(r) => Err((r, Some(Box::new(snap)))),
                        })
                    })
                    .await
            }
            .unwrap_or_else(|e| {
                Err((
                    policy::Refusal {
                        error: UaError::denied(
                            "policy_unavailable",
                            format!("policy gate failed closed: {e}"),
                        ),
                        rule: String::new(),
                    },
                    None,
                ))
            });
            match verdict {
                Ok(((door, own, rule), guard)) => {
                    if let (Some(span), Some(rule_name)) = (span, rule.as_deref()) {
                        span.record("ua.policy.rule", rule_name);
                    }
                    matched_policy_rule = rule;
                    reservation = guard;
                    policy_gated = matches!(door, Verdict::RequireApproval(_));
                    route_policy_gated = matches!(own, Verdict::RequireApproval(_));
                }
                Err((refusal, refused_snap)) => {
                    if let Some(span) = span.filter(|_| !refusal.rule.is_empty()) {
                        span.record("ua.policy.rule", refusal.rule.as_str());
                    }
                    record_decision_routed_with_policy(
                        hub,
                        &caller,
                        name,
                        routed,
                        &refusal.error,
                        &refusal.rule,
                        refused_snap.as_deref(),
                    )
                    .await;
                    return Err(refusal.error);
                }
            }
        } else {
            let builtin_snap = crate::policy_binding::PolicySnapshot {
                digest: crate::policy_binding::builtin_default_sha256(),
                revision: None,
                mode: crate::policy_binding::PolicyBindingMode::UnregisteredBuiltin,
                latest_captured_revision: None,
            };
            if !crate::policy_binding::is_require_captured_admission_exempt(name, &args)
                && let Err(err) =
                    crate::policy_binding::require_captured_if_configured(hub.cfg(), &builtin_snap)
            {
                record_decision_routed(hub, &caller, name, routed, &err, "").await;
                return Err(err);
            }
            reservation.set_policy(Some(builtin_snap), None);
        }

        // The prod-action identity check, for the tool called and for an
        // always-gated standalone tool a routed action runs.
        let standalone_always = route
            .as_ref()
            .and_then(Route::standalone)
            .and_then(|s| self.tools.get(s))
            .filter(|d| d.always_gated)
            .map(|d| d.name);
        for prod in def.always_gated.then_some(name).into_iter().chain(standalone_always) {
            if let Err(refusal) = policy::check_prod_action(hub.cfg(), &caller, prod) {
                record_decision_routed(hub, &caller, name, routed, &refusal.error, &refusal.rule).await;
                release_reservation(&mut reservation).await;
                return Err(refusal.error);
            }
        }

        Ok(Admitted {
            caller,
            resolved_profile: eff_resolved,
            args,
            policy_gated,
            policy_rule: matched_policy_rule,
            reservation,
            route,
            route_policy_gated,
            permit,
        })
    }
}

/// Refuse an unauthenticated (`ActorKind::Anonymous`) caller whenever `orgs`
/// holds any organization other than the default (active or suspended) or
/// cannot be read (`auth_required_multi_org`), and refuse any caller whose
/// organization `orgs` does not hold or holds as suspended, before anything
/// runs: no handler, no grant or policy evaluation, no `tool_calls` row and
/// no decision event (an event or row for an organization that does not exist
/// could not be written anyway).
///
/// One primary-key read per call of another organization. The default
/// organization is seeded with the schema and cannot be deleted, so verified
/// default-organization non-person callers skip it; anonymous callers still
/// re-check `orgs` on every call so creating a second organization closes
/// stdio/CLI/anonymous access immediately with zero window. It is checked here
/// rather than only when a credential resolves because the registry is the one
/// path every caller takes (HTTP and MCP credentials, the hub's own per
/// organization jobs, stdio, CLI, tests), and rather than cached because a
/// suspension or second organization must apply to the next call.
///
/// A person's Control Center session also passes the membership gate here
/// (slice M2c, [`ua_org::authz::membership_gate`]): its membership is re-read
/// on every call, an auditor makes only `read_only` calls, and in a
/// suspended organization an owner or auditor makes only `read_only` calls
/// while every other caller is refused as before. A failed read refuses.
async fn require_caller_org(hub: &Hub, caller: &Caller, read_only: bool) -> UaResult<()> {
    let anon = ua_org::authz::anonymous(caller);
    let person = ua_org::authz::person_user_id(caller).is_some();
    if caller.org_id == ua_core::DEFAULT_ORG && !person && !anon {
        return Ok(());
    }
    let who = caller.clone();
    let read_res = hub
        .db()
        .read_async(move |c| {
            if anon {
                ua_org::authz::require_single_org_for_anonymous(c)?;
            }
            if who.org_id == ua_core::DEFAULT_ORG && !person {
                return Ok((Some("active".to_string()), Ok(())));
            }
            use rusqlite::OptionalExtension;
            let status = c
                .query_row("SELECT status FROM orgs WHERE id = ?1", [&who.org_id], |r| r.get(0))
                .optional()?;
            Ok((status, ua_org::authz::membership_gate(c, &who, read_only)))
        })
        .await;
    let (status, gate) = match read_res {
        Ok(pair) => pair,
        Err(e) if anon && e.reason_code() != Some("auth_required_multi_org") => {
            return Err(UaError::denied(
                "auth_required_multi_org",
                "authentication required: unauthenticated local/stdio access is \
                 single-organization only; authenticate over HTTP/MCP with a verified credential",
            ));
        }
        Err(e) => return Err(e),
    };
    match status.as_deref() {
        None => Err(UaError::denied(
            "unknown_organization",
            format!("unknown organization {:?}; nothing ran and nothing was written", caller.org_id),
        )),
        // A person's session reads its organization through its membership:
        // the gate decides, suspended or not.
        Some(_) if person => gate,
        Some("active") => Ok(()),
        Some(_) => Err(UaError::denied(
            "organization_suspended",
            format!("organization {:?} is suspended; nothing ran and nothing was written", caller.org_id),
        )),
    }
}

/// The approval one call must hold (see [`Registry::gate_plan`]).
struct GatePlan<'a> {
    /// Some approval gate applies (the call is not skip-eligible).
    gated: bool,
    /// What the registry gate binds; `None` when nothing is gated or a
    /// handler gates the call itself.
    bind: Option<Bind<'a>>,
}

/// The tool name an approval binds, and the definition and arguments whose
/// projection is its payload.
struct Bind<'a> {
    name: String,
    def: &'a ToolDef,
    args: &'a Value,
    /// True when any policy `require_approval` rule fired for this call.
    /// Policy-gated calls stay strictly one-shot (`#3185` Slice 1).
    policy_gated: bool,
}

impl Bind<'_> {
    fn payload(&self, cfg: &ua_core::Config) -> UaResult<Value> {
        match self.def.gate_payload {
            Some(f) => Ok(f(cfg, self.args)),
            None if self.def.secret_args => Err(unprojected_secret(&self.name)),
            None => Ok(self.args.clone()),
        }
    }

    /// Whether this binding is eligible for a scoped reusable pass (`#3185`
    /// Slice 1): policy `require_approval` rules stay strictly one-shot, and
    /// only compiled opt-in non-`always_gated`, non-`secret_args`,
    /// non-`gates_in_handler` tools participate.
    fn reusable_eligible(&self) -> bool {
        !self.policy_gated
            && self.def.reusable_pass_allowed
            && !self.def.always_gated
            && !self.def.secret_args
            && !self.def.gates_in_handler
    }
}

/// The action a profile's action allow-list is checked against: the
/// `action` as the caller wrote it (the lists name actions that way, e.g.
/// `plan_create` for `plan_manage`), or, when the call names none (absent or
/// `null`), the tool's default action, which is what the call runs (see
/// [`crate::routes::action_of`]). `None` for a tool with no action.
fn profile_action<'a>(name: &str, args: &'a Value) -> Option<&'a str> {
    match args.get("action") {
        Some(Value::String(s)) => Some(s.as_str()),
        None | Some(Value::Null) => crate::routes::manager(name).and_then(|m| m.default_action),
        Some(_) => None,
    }
}

/// A gated call of a tool whose arguments carry a secret and that has no
/// projection: refused rather than park the secret in the approvals table.
fn unprojected_secret(name: &str) -> UaError {
    UaError::denied(
        "secret_args_unprojected",
        format!("tool {name} carries a secret argument and has no approval projection; it cannot be gated"),
    )
}

/// A call that passed every check before the approval gate.
struct Admitted {
    /// The caller, with any policy overlay applied.
    caller: Caller,
    /// The caller's effective resolved profile (including any overlay or
    /// incomparable-subset intersection).
    resolved_profile: Arc<ua_core::ResolvedProfile>,
    /// The arguments after the session grant's narrowing.
    args: Value,
    /// A policy `require_approval` rule matched.
    policy_gated: bool,
    /// Matched policy rule name, if any.
    policy_rule: Option<String>,
    /// The reserved `tool_calls` row, when a policy was evaluated. Dropped on
    /// cancel so an in-flight `'running'` row is not stranded.
    reservation: ReservationGuard,
    /// The action of a consolidated tool, resolved.
    route: Option<Route>,
    /// A policy `require_approval` rule matched the action's own name.
    route_policy_gated: bool,
    /// The organization's slot this call holds, when limits are on.
    permit: Option<Arc<Permit>>,
}

/// What [`Registry::approval_request`] found.
#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalRequest {
    /// The approval would bind this payload under this tool name (the tool
    /// called, or the standalone tool or `tool:action` key a consolidated
    /// tool's action is gated as). `reusable_eligible` is `true` only when
    /// the call is gated by `approval_tools` (not a policy `require_approval`
    /// rule) on a compiled opt-in tool.
    Payload { tool: String, payload: Value, reusable_eligible: bool },
    /// No rule gates the call, so there is nothing to approve.
    NotGated,
    /// The tool evaluates its gate in its handler on values it resolves;
    /// call the tool itself to park its approval.
    GatesInHandler,
}

/// Keep person call history separate from the legacy agent-label lookup.
pub(crate) const TOOL_CALLS_USER: ua_store::SchemaPart = ua_store::SchemaPart {
    name: "tool_calls.v4.user",
    sql: "ALTER TABLE tool_calls ADD COLUMN caller_user_id TEXT;",
};

/// One `tool_calls` row (no arguments, no results).
struct Row {
    /// The caller's organization: every row records where the call was made.
    org_id: String,
    tool: String,
    /// For a call of a consolidated tool, the standalone tool (or
    /// `tool:action` key) its action ran.
    action_tool: Option<String>,
    caller: String,
    caller_user_id: Option<String>,
    profile: String,
    transport: String,
    started_at: String,
    duration_ms: i64,
    outcome: String,
    page: bool,
    policy_snapshot: Option<crate::policy_binding::PolicySnapshot>,
    policy_rule: Option<String>,
}

impl Row {
    #[allow(clippy::too_many_arguments)]
    fn new(
        caller: &Caller,
        tool: Recorded<'_>,
        started_at: String,
        elapsed: std::time::Duration,
        outcome: String,
        page: bool,
        policy_snapshot: Option<crate::policy_binding::PolicySnapshot>,
        policy_rule: Option<String>,
    ) -> Self {
        Self {
            org_id: caller.org_id.clone(),
            tool: tool.tool.to_string(),
            action_tool: tool.action_tool.map(str::to_string),
            caller: caller.label.clone(),
            caller_user_id: ua_org::authz::person_user_id(caller).map(str::to_owned),
            profile: caller.profile.as_str().to_string(),
            transport: transport_name(caller),
            started_at,
            duration_ms: elapsed.as_millis() as i64,
            outcome,
            page,
            policy_snapshot,
            policy_rule,
        }
    }
}

async fn insert_row(hub: &Hub, row: Row) {
    let res = hub
        .db()
        .write_async(move |tx| {
            if let Some(ref snap) = row.policy_snapshot {
                crate::policy_binding::observe_in_tx(tx, snap)?;
            }
            let (p_dig, p_rev, p_mode) = match row.policy_snapshot {
                Some(ref s) => (Some(s.digest.as_str()), s.revision, Some(s.mode.as_str())),
                None => (None, None, None),
            };
            tx.execute(
                "INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome, \
                 page, action_tool, caller_user_id, policy_digest, policy_revision, policy_binding_mode, policy_rule) \
                 VALUES (?10, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?11, ?12, ?13, ?14, ?15)",
                rusqlite::params![
                    row.tool,
                    row.caller,
                    row.profile,
                    row.transport,
                    row.started_at,
                    row.duration_ms,
                    row.outcome,
                    row.page,
                    row.action_tool,
                    row.org_id,
                    row.caller_user_id,
                    p_dig,
                    p_rev,
                    p_mode,
                    row.policy_rule,
                ],
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "could not record tool call");
    }
}

/// One row per completed call in `tool_calls` (no arguments, no results):
/// the reservation's row finished, or a new row (`page` marks a page-scope
/// read, see [`page_reads`]).
#[allow(clippy::too_many_arguments)]
async fn record_call<T>(
    hub: &Hub,
    caller: &Caller,
    tool: Recorded<'_>,
    started_at: String,
    elapsed: std::time::Duration,
    result: &UaResult<T>,
    reservation: &mut ReservationGuard,
    page: bool,
) {
    let outcome = match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    };
    record_call_outcome(hub, caller, tool, started_at, elapsed, outcome, reservation, page).await;
}

/// Record a `tool_calls` row with an explicit outcome string (`"ok"`,
/// `"cancelled"`, or `UaError::code()`), updating and disarming any held
/// policy reservation.
#[allow(clippy::too_many_arguments)]
async fn record_call_outcome(
    hub: &Hub,
    caller: &Caller,
    tool: Recorded<'_>,
    started_at: String,
    elapsed: std::time::Duration,
    outcome: &str,
    reservation: &mut ReservationGuard,
    page: bool,
) {
    let row = Row::new(
        caller,
        tool,
        started_at,
        elapsed,
        outcome.to_string(),
        page,
        reservation.policy_snapshot().cloned(),
        reservation.policy_rule().map(str::to_string),
    );
    let Some(id) = reservation.id() else { return insert_row(hub, row).await };
    let res = hub
        .db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE tool_calls SET duration_ms = ?2, outcome = ?3 WHERE org_id = ?4 AND id = ?1",
                rusqlite::params![id, row.duration_ms, row.outcome, row.org_id],
            )?;
            Ok(())
        })
        .await;
    match res {
        Ok(()) => {
            reservation.disarm();
        }
        Err(e) => {
            // Keep the guard armed so `Drop` transitions the row to `'internal'`
            // (or deletes it if work never started) instead of leaving it at `'running'`.
            tracing::warn!(error = %e, "could not record tool call");
        }
    }
}

/// The names one `tool_calls` row records: the tool called, and the action
/// a consolidated tool ran.
#[derive(Clone, Copy)]
struct Recorded<'a> {
    tool: &'a str,
    action_tool: Option<&'a str>,
}

/// Whether a session credential's grant admits `tool` past the caller's
/// (`acp-session`) profile: only for a tool the grant itself confines to its
/// dispatch run ([`crate::grant::SessionGrant::admits_beyond_profile`]). A
/// grant is bound only for a verified session credential, so no other
/// caller reaches this. The grant holds such a tool only while the agent's
/// effective profile allows it (`run_ceiling`, at every verify), which is
/// what [`Registry::visible_to`] relies on; [`Registry::call`] checks the
/// effective profile again.
fn grant_admits(grant: Option<&crate::grant::SessionGrant>, tool: &str) -> bool {
    grant.is_some_and(|g| g.admits_beyond_profile(tool))
}

async fn record_decision(hub: &Hub, caller: &Caller, tool: &str, err: &UaError) {
    record_decision_rule(hub, caller, tool, err, "").await
}

/// Append an `agent.gateway.decision` deny event. `rule` names the policy
/// rule that fired; it is empty for profile and approval refusals.
pub(crate) async fn record_decision_rule(hub: &Hub, caller: &Caller, tool: &str, err: &UaError, rule: &str) {
    record_decision_routed(hub, caller, tool, None, err, rule).await
}

/// [`record_decision_rule`] for a call of a consolidated tool: the event
/// names the tool called (`tool`) and the action it would have run
/// (`action_tool`: the standalone tool or `tool:action` key).
pub(crate) async fn record_decision_routed(
    hub: &Hub,
    caller: &Caller,
    tool: &str,
    action_tool: Option<&str>,
    err: &UaError,
    rule: &str,
) {
    record_decision_routed_with_policy(hub, caller, tool, action_tool, err, rule, None).await;
}

async fn record_decision_routed_with_policy(
    hub: &Hub,
    caller: &Caller,
    tool: &str,
    action_tool: Option<&str>,
    err: &UaError,
    rule: &str,
    policy_snap: Option<&crate::policy_binding::PolicySnapshot>,
) {
    let reason_code = match err {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.code().to_string(),
    };
    let mut payload = json!({
        "tool": tool,
        "decision": "deny",
        "reason_code": reason_code,
        "reason": err.to_string(),
        "profile": caller.profile.as_str(),
    });
    if !rule.is_empty() {
        payload["rule"] = json!(rule);
    }
    if let Some(a) = action_tool {
        payload["action_tool"] = json!(a);
    }
    let originator = caller.label.clone();
    // The denial belongs to the caller's organization: its audit stream, not
    // the default organization's (a non-default org's refusals must stay
    // readable by that org and hidden from `default`).
    let org_id = caller.org_id.clone();
    let policy_snap = policy_snap.cloned();
    let res = hub
        .db()
        .write_async(move |tx| {
            if let Some(ref snap) = policy_snap {
                crate::policy_binding::observe_in_tx(tx, snap)?;
            }
            ledger::append(tx, EventInput::new(&org_id, "agent.gateway.decision", payload).by(originator))?;
            Ok(())
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "could not record gateway decision");
    }
}

fn transport_name(caller: &Caller) -> String {
    serde_json::to_value(caller.transport)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn actor_kind_name(caller: &Caller) -> String {
    serde_json::to_value(caller.kind).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Only emit `gen_ai.agent.id` for non-human principals (`Agent`, `Node`, or
/// `System`); omit `PrincipalKind::User` and absent principals so human/person
/// `users.id` values stay out of exported traces (`docs/telemetry.md`).
fn agent_span_id(caller: &Caller) -> Option<&str> {
    match caller.principal() {
        Some((PrincipalKind::Agent | PrincipalKind::Node | PrincipalKind::System, id)) => Some(id),
        Some((PrincipalKind::User, _)) | None => None,
    }
}

/// Only emit `gen_ai.agent.name` for automated agents or system callers;
/// omit human/person/anonymous labels so personal identifiers stay out of
/// exported traces (`docs/telemetry.md`).
fn agent_span_name<'a>(caller: &'a Caller, caller_kind: &str) -> Option<&'a str> {
    matches!(caller_kind, "agent" | "system").then_some(caller.label.as_str())
}

/// Build the OpenTelemetry GenAI semantic convention `execute_tool` span for a
/// governed call (`docs/telemetry.md`). Never records arguments, results,
/// raw error messages, or session keys.
fn tool_call_span(def: &ToolDef, caller: &Caller) -> tracing::Span {
    let tool_type = if def.name == "mcp_gateway" { "extension" } else { "function" };
    let caller_kind = actor_kind_name(caller);
    let transport = transport_name(caller);
    tracing::info_span!(
        "execute_tool",
        otel.name = %format!("execute_tool {}", def.name),
        otel.kind = "internal",
        otel.status_code = tracing::field::Empty,
        otel.status_message = tracing::field::Empty,
        otel.status_description = tracing::field::Empty,
        gen_ai.operation.name = "execute_tool",
        gen_ai.tool.name = def.name,
        gen_ai.tool.type = tool_type,
        gen_ai.agent.id = agent_span_id(caller),
        gen_ai.agent.name = agent_span_name(caller, &caller_kind),
        ua.org.id = tracing::field::Empty,
        ua.caller.kind = %caller_kind,
        ua.caller.profile = tracing::field::Empty,
        ua.transport = %transport,
        ua.tool.family = def.family,
        ua.tool.action = tracing::field::Empty,
        ua.tool.read_only = def.read_only,
        ua.tool.always_gated = def.always_gated,
        ua.tool.page_skip = tracing::field::Empty,
        ua.approval.gated = tracing::field::Empty,
        ua.approval.outcome = tracing::field::Empty,
        ua.approval.id = tracing::field::Empty,
        ua.outcome = tracing::field::Empty,
        ua.policy.rule = tracing::field::Empty,
        ua.error.reason_code = tracing::field::Empty,
        error.type = tracing::field::Empty,
    )
}

fn record_span_cancelled(span: &tracing::Span) {
    span.record("ua.outcome", "cancelled");
    span.record("error.type", "cancelled");
    span.record("otel.status_code", "ERROR");
    span.record("otel.status_message", "cancelled");
    span.record("otel.status_description", "cancelled");
}

/// Record bounded completion attributes (`ua.outcome`, `error.type`,
/// `otel.status_code`, `otel.status_message`, `ua.error.reason_code`, and
/// handler-parked approval ids) without ever emitting raw error strings.
fn record_span_outcome<T>(span: &tracing::Span, result: &UaResult<T>) {
    match result {
        Ok(_) => {
            span.record("ua.outcome", "ok");
            span.record("otel.status_code", "OK");
        }
        Err(e) => {
            let code = e.code();
            let outcome = match code {
                "approval_required" => "approval_required",
                "denied" => "denied",
                _ => "error",
            };
            span.record("ua.outcome", outcome);
            span.record("error.type", code);
            span.record("otel.status_code", "ERROR");
            span.record("otel.status_message", code);
            span.record("otel.status_description", code);
            if let Some(rc) = e.reason_code() {
                span.record("ua.error.reason_code", rc);
            }
            if let UaError::ApprovalRequired { approval_id, .. } = e {
                span.record("ua.approval.gated", true);
                span.record("ua.approval.outcome", "pending");
                span.record("ua.approval.id", *approval_id);
            }
        }
    }
}

/// Insert an in-flight `tool_calls` row (outcome `running`) so policy limits
/// see calls that have not finished yet. Returns its id.
fn reserve_call(
    tx: &rusqlite::Transaction<'_>,
    caller: &Caller,
    tool: &str,
    action_tool: Option<&str>,
    policy_snapshot: Option<&crate::policy_binding::PolicySnapshot>,
    policy_rule: Option<&str>,
) -> rusqlite::Result<i64> {
    let (p_dig, p_rev, p_mode) = match policy_snapshot {
        Some(s) => (Some(s.digest.as_str()), s.revision, Some(s.mode.as_str())),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome, \
         action_tool, caller_user_id, policy_digest, policy_revision, policy_binding_mode, policy_rule) \
         VALUES (?7, ?1, ?2, ?3, ?4, ?5, 0, 'running', ?6, ?8, ?9, ?10, ?11, ?12)",
        rusqlite::params![
            tool,
            caller.label,
            caller.profile.as_str(),
            transport_name(caller),
            ua_core::time::now(),
            action_tool,
            caller.org_id,
            ua_org::authz::person_user_id(caller),
            p_dig,
            p_rev,
            p_mode,
            policy_rule,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// The pre-gate of the tool called and, for a routed action, of the
/// standalone tool it runs (on the action's arguments).
fn pre_gate_check(
    reg: &Registry,
    cfg: &ua_core::Config,
    def: &ToolDef,
    route: Option<&Route>,
    caller: &Caller,
    args: &Value,
) -> UaResult<()> {
    if let Some(f) = def.pre_gate {
        f(cfg, caller, args)?;
    }
    if let Some(r) = route
        && let Some(d) = r.standalone().and_then(|s| reg.tools.get(s))
        && let Some(f) = d.pre_gate
    {
        f(cfg, caller, &r.args)?;
    }
    Ok(())
}

/// RAII guard for an in-flight `tool_calls` reservation (`outcome = 'running'`).
///
/// Before ownership transfers to the work task (`work_started == false`), no
/// tool handler has run yet, so dropping the guard deletes the `'running'` row
/// and frees the policy slot. Once ownership transfers to the task running the
/// handler (`work_started == true`), a normal caller disconnect cannot drop
/// the guard; if the work task itself unwinds abnormally (panic) before
/// [`record_call`] finishes, [`Drop`] transitions the row to `'internal'` so it
/// is neither stranded as `'running'` nor deleted after side effects may have
/// committed.
struct ReservationGuard {
    hub: Hub,
    org_id: String,
    id: Option<i64>,
    work_started: bool,
    policy_snapshot: Option<crate::policy_binding::PolicySnapshot>,
    policy_rule: Option<String>,
    /// The call's hold, kept until a dropped guard has cleaned up.
    hold: Option<Hold>,
}

impl ReservationGuard {
    fn new(hub: Hub, org_id: String, id: Option<i64>) -> Self {
        Self { hub, org_id, id, work_started: false, policy_snapshot: None, policy_rule: None, hold: None }
    }

    fn set_policy(&mut self, snapshot: Option<crate::policy_binding::PolicySnapshot>, rule: Option<String>) {
        self.policy_snapshot = snapshot;
        self.policy_rule = rule;
    }

    fn policy_snapshot(&self) -> Option<&crate::policy_binding::PolicySnapshot> {
        self.policy_snapshot.as_ref()
    }

    fn policy_rule(&self) -> Option<&str> {
        self.policy_rule.as_deref()
    }

    fn id(&self) -> Option<i64> {
        self.id
    }

    fn transfer_to_work(&mut self) {
        self.work_started = true;
    }

    fn disarm(&mut self) -> Option<i64> {
        self.id.take()
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else { return };
        let hub = self.hub.clone();
        let org = self.org_id.clone();
        let work_started = self.work_started;
        let finish = move |tx: &mut ua_store::WriteTx<'_>| {
            if work_started {
                tx.mark_running_tool_call_internal(&org, id)?;
            } else {
                tx.delete_running_tool_call(&org, id)?;
            }
            Ok(())
        };
        let hold = self.hold.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _hold = hold;
                if let Err(e) = hub.db().write_async(finish).await {
                    tracing::warn!(error = %e, "could not finalize a dropped tool_calls reservation");
                }
            });
        } else if let Err(e) = hub.db().write(finish) {
            tracing::warn!(error = %e, "could not finalize a dropped tool_calls reservation");
        }
    }
}

/// Drop the reservation for a call that never ran (parked or refused later).
async fn release_reservation(reservation: &mut ReservationGuard) {
    let Some(id) = reservation.id() else { return };
    let org = reservation.org_id.clone();
    let res = reservation
        .hub
        .db()
        .write_async(move |tx| {
            tx.delete_running_tool_call(&org, id)?;
            Ok(())
        })
        .await;
    match res {
        Ok(()) => {
            reservation.disarm();
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not release a tool_calls reservation");
        }
    }
}

#[cfg(test)]
static RESERVING_WRITE_HOOK: std::sync::Mutex<Option<(String, tokio::sync::oneshot::Sender<()>)>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn notify_reserving_write_entered(tool_name: &str) {
    if let Ok(mut slot) = RESERVING_WRITE_HOOK.lock()
        && slot.as_ref().is_some_and(|(name, _)| name == tool_name)
        && let Some((_, tx)) = slot.take()
    {
        let _ = tx.send(());
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use ua_core::Profile;

    use super::profile_action;

    #[test]
    fn a_call_with_no_action_is_filtered_as_the_default_action() {
        // Absent and null are the default action; a written action is as
        // written; a tool without actions has none.
        assert_eq!(profile_action("oauth_device_manage", &json!({})), Some("list"));
        assert_eq!(profile_action("oauth_device_manage", &json!({ "action": null })), Some("list"));
        assert_eq!(profile_action("config_revision_manage", &json!({})), Some("list"));
        assert_eq!(profile_action("mcp_gateway", &json!({})), Some("call"));
        assert_eq!(profile_action("node_config", &json!({})), Some("get"));
        assert_eq!(profile_action("oauth_device_manage", &json!({ "action": "revoke" })), Some("revoke"));
        assert_eq!(profile_action("plan_manage", &json!({ "action": "plan_create" })), Some("plan_create"));
        assert_eq!(profile_action("plan_manage", &json!({})), None, "no default: route() refuses it");
        assert_eq!(profile_action("task_add", &json!({})), None);
        // So an allow-list that excludes the default refuses a call naming
        // none, as it refuses one naming the default. No shipped allow-list
        // profile sees a default-action tool, so this is the filter itself:
        // research sees plan_manage and lists `plan_create` but not `list`.
        let filter = |p: Profile, tool: &str, args: serde_json::Value| {
            profile_action(tool, &args).is_none_or(|a| p.allows_action(tool, a))
        };
        assert!(!filter(Profile::Research, "plan_manage", json!({ "action": "list" })));
        assert!(filter(Profile::Research, "plan_manage", json!({ "action": "plan_create" })));
        for tool in ["oauth_device_manage", "config_revision_manage", "mcp_gateway", "node_config"] {
            assert!(!filter(Profile::Research, tool, json!({})), "{tool}");
            assert!(filter(Profile::Coordinator, tool, json!({})), "{tool}");
        }
    }

    #[test]
    fn reservation_guard_cleans_up_synchronously_outside_tokio() {
        let hub = crate::Hub::in_memory(ua_core::Config::for_home(std::env::temp_dir())).unwrap();
        let caller = ua_core::Caller::local("builder-1", ua_core::identity::Transport::Stdio);
        let id = hub
            .db()
            .write(|tx| Ok(super::reserve_call(tx, &caller, "task_list", None, None, None)?))
            .unwrap();
        let count_running = || -> i64 {
            hub.db()
                .read(|c| {
                    Ok(c.query_row("SELECT COUNT(*) FROM tool_calls WHERE outcome = 'running'", [], |r| {
                        r.get(0)
                    })?)
                })
                .unwrap()
        };
        assert_eq!(count_running(), 1);
        {
            let _guard = super::ReservationGuard::new(hub.clone(), caller.org_id.clone(), Some(id));
        }
        assert_eq!(count_running(), 0);
    }

    #[tokio::test]
    async fn cancellation_before_ownership_transfer_releases_reservation_and_slot() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "rules:\n  - name: one_slot\n    type: rate_limit\n    tool: pre_transfer_tool\n    max_calls: 1\n    window_seconds: 60\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let hub = crate::Hub::in_memory(cfg).unwrap();
        let mut reg = crate::Registry::default();
        reg.add(crate::tool(
            "pre_transfer_tool",
            "test tool for pre-transfer cancel",
            |_ctx, _: serde_json::Value| async move { Ok(json!({ "ok": true })) },
        ));
        let caller = ua_core::Caller {
            kind: ua_core::ActorKind::Agent,
            enforce_profile: false,
            ..ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http)
        };

        let count_running = || -> i64 {
            hub.db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM tool_calls WHERE tool = 'pre_transfer_tool' AND outcome = 'running'",
                        [],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        };

        // Admit reserves the `'running'` row before ownership transfers to any handler.
        let admitted = reg.admit(&hub, &caller, "pre_transfer_tool", json!({}), true, None).await.unwrap();
        assert_eq!(count_running(), 1);

        // Dropping `Admitted` (cancelling before handler launch) deletes the reservation.
        drop(admitted);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while count_running() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(count_running(), 0, "pre-transfer cancellation must release the running reservation");

        // The rate-limit slot is free again because no work ever started.
        let out = reg.call(&hub, &caller, "pre_transfer_tool", json!({})).await.unwrap();
        assert_eq!(out["ok"], true);
    }

    #[test]
    fn dropped_guard_after_work_started_marks_internal_instead_of_deleting() {
        let hub = crate::Hub::in_memory(ua_core::Config::for_home(std::env::temp_dir())).unwrap();
        let caller = ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http);
        let id = hub
            .db()
            .write(|tx| Ok(super::reserve_call(tx, &caller, "task_list", None, None, None)?))
            .unwrap();
        {
            let mut guard = super::ReservationGuard::new(hub.clone(), caller.org_id.clone(), Some(id));
            guard.transfer_to_work();
        }
        let outcome: String = hub
            .db()
            .read(|c| Ok(c.query_row("SELECT outcome FROM tool_calls WHERE id = ?1", [id], |r| r.get(0))?))
            .unwrap();
        assert_eq!(outcome, "internal");
    }

    #[tokio::test]
    async fn handler_panic_inside_tokio_marks_reserved_row_internal() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let hub = crate::Hub::in_memory(cfg).unwrap();
        let mut reg = crate::Registry::default();
        reg.add(crate::tool(
            "panicking_tool",
            "panics inside handler",
            |_ctx, _: serde_json::Value| async move {
                panic!("simulated handler panic");
            },
        ));
        let caller = ua_core::Caller {
            kind: ua_core::ActorKind::Agent,
            enforce_profile: false,
            ..ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http)
        };

        let err = reg.call(&hub, &caller, "panicking_tool", json!({})).await.unwrap_err();
        assert_eq!(err.code(), "internal", "panicking handler should return internal error: {err:?}");

        let outcome = || -> String {
            hub.db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT outcome FROM tool_calls WHERE tool = 'panicking_tool' ORDER BY id DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while outcome() == "running" && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(outcome(), "internal", "Drop must transition panicked work row from running to internal");
    }

    #[tokio::test]
    async fn record_call_update_error_keeps_guard_armed_so_drop_marks_internal() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let hub = crate::Hub::in_memory(cfg).unwrap();
        // Force `record_call`'s `'ok'` UPDATE to fail while allowing `Drop`'s
        // `'internal'` transition to succeed.
        hub.db()
            .write(|tx| {
                tx.execute_batch(
                    "CREATE TRIGGER fail_ok_outcome_update BEFORE UPDATE OF outcome ON tool_calls \
                     WHEN NEW.outcome = 'ok' \
                     BEGIN SELECT RAISE(ABORT, 'simulated record_call update failure'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let mut reg = crate::Registry::default();
        reg.add(crate::tool("ok_tool", "returns ok", |_ctx, _: serde_json::Value| async move {
            Ok(json!({ "ok": true }))
        }));
        let caller = ua_core::Caller {
            kind: ua_core::ActorKind::Agent,
            enforce_profile: false,
            ..ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http)
        };

        let out = reg.call(&hub, &caller, "ok_tool", json!({})).await.unwrap();
        assert_eq!(out["ok"], true);

        let outcome = || -> String {
            hub.db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT outcome FROM tool_calls WHERE tool = 'ok_tool' ORDER BY id DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while outcome() == "running" && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            outcome(),
            "internal",
            "failed record_call UPDATE must leave ReservationGuard armed so Drop marks it internal"
        );
    }

    #[tokio::test]
    async fn cancelling_admit_while_reserving_write_is_in_flight_does_not_leak_row() {
        struct HookGuard;
        impl Drop for HookGuard {
            fn drop(&mut self) {
                if let Ok(mut slot) = super::RESERVING_WRITE_HOOK.lock() {
                    *slot = None;
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "rules:\n  - name: one_slot\n    type: rate_limit\n    tool: cancel_admit_tool\n    max_calls: 1\n    window_seconds: 60\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let limits = dir.path().join("limits.yaml");
        std::fs::write(
            &limits,
            "enabled: true\nceiling: {requests_per_second: 1000, request_burst: 1000, \
             writes_per_second: 1000, write_burst: 1000, in_flight: 1, writes_in_flight: 1}\n",
        )
        .unwrap();
        cfg.organization_limits_file = Some(limits);
        // Use a file-backed store so `require_caller_org` runs on a reader
        // connection and `admit` reaches the reserving write mutex before we abort it.
        let hub = crate::Hub::open(cfg).unwrap().with_limits(None);
        assert_eq!(hub.org_limits_fault(), None);
        // A token accrues each millisecond from here.
        std::thread::sleep(std::time::Duration::from_millis(5));
        hub.db()
            .write(|tx| {
                tx.execute_batch(
                    "CREATE TABLE test_admit_inserts (n INTEGER NOT NULL); \
                     CREATE TRIGGER count_cancel_admit_inserts AFTER INSERT ON tool_calls \
                     WHEN NEW.tool = 'cancel_admit_tool' \
                     BEGIN INSERT INTO test_admit_inserts (n) VALUES (1); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let mut reg = crate::Registry::default();
        reg.add(crate::tool("cancel_admit_tool", "test tool", |_ctx, _: serde_json::Value| async move {
            Ok(json!({ "ok": true }))
        }));
        let caller = ua_core::Caller {
            kind: ua_core::ActorKind::Agent,
            enforce_profile: false,
            ..ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http)
        };

        // Hold the writer lock on a background thread so `admit`'s reserving
        // `spawn_blocking` write is definitely in flight when we cancel `admit`.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let hub_blocker = hub.clone();
        let blocker = std::thread::spawn(move || {
            hub_blocker
                .db()
                .write(|_tx| {
                    locked_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });
        locked_rx.recv().unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = super::RESERVING_WRITE_HOOK.lock().unwrap();
            *slot = Some(("cancel_admit_tool".to_string(), entered_tx));
        }
        let _hook_guard = HookGuard;

        let admit_task = {
            let reg = reg.clone();
            let hub = hub.clone();
            let caller = caller.clone();
            tokio::spawn(
                async move { reg.admit(&hub, &caller, "cancel_admit_tool", json!({}), true, None).await },
            )
        };
        // Wait until `admit`'s `spawn_blocking` closure is actively running (and
        // about to block on the held writer mutex) before aborting `admit_task`.
        // Once the blocking closure has started, Tokio cannot cancel it, so it
        // is guaranteed to commit and then drop its `ReservationGuard` when detached.
        tokio::time::timeout(std::time::Duration::from_secs(10), entered_rx)
            .await
            .expect("admit did not enter reserving write within 10s")
            .expect("reserving write hook dropped before signalling");
        admit_task.abort();
        let _ = admit_task.await;
        let in_flight = || hub.org_limits_usage(&caller).unwrap().in_flight;
        assert_eq!(in_flight(), 1, "the write still waiting keeps the organization's slot");

        // Release the writer lock so the in-flight reserving write commits onto
        // the now-detached blocking task; its `ReservationGuard` must drop and
        // clean up the `'running'` row.
        release_tx.send(()).unwrap();
        blocker.join().unwrap();

        let count_inserts = || -> i64 {
            hub.db()
                .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM test_admit_inserts", [], |r| r.get(0))?))
                .unwrap()
        };
        let count_running = || -> i64 {
            hub.db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM tool_calls WHERE tool = 'cancel_admit_tool' AND outcome = 'running'",
                        [],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while (count_inserts() == 0 || count_running() > 0 || in_flight() > 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(count_inserts(), 1, "reserving write must have committed after admit was aborted");
        assert_eq!(count_running(), 0, "cancelled in-flight admit must not leak a running row");
        assert_eq!(in_flight(), 0, "the slot is back once the reservation is cleaned up");

        // The single rate-limit slot is free again.
        let out = reg.call(&hub, &caller, "cancel_admit_tool", json!({})).await.unwrap();
        assert_eq!(out["ok"], true);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn spawned_policy_work_task_inherits_current_tracing_span() {
        use std::sync::Mutex;
        use tracing::Instrument;
        use tracing_subscriber::registry::LookupSpan;

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let hub = crate::Hub::in_memory(cfg).unwrap();
        let seen = std::sync::Arc::new(Mutex::new(None::<(String, Option<tracing::span::Id>)>));
        let seen_in_handler = seen.clone();
        let mut reg = crate::Registry::default();
        reg.add(crate::tool("span_tool", "records current span id", move |_ctx, _: serde_json::Value| {
            let seen_in_handler = seen_in_handler.clone();
            async move {
                let cur = tracing::Span::current();
                let name = cur.metadata().map(|m| m.name().to_string()).unwrap_or_default();
                *seen_in_handler.lock().unwrap() = Some((name, cur.id()));
                Ok(json!({ "ok": true }))
            }
        }));
        let caller = ua_core::Caller {
            kind: ua_core::ActorKind::Agent,
            enforce_profile: false,
            ..ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http)
        };

        let sub = std::sync::Arc::new(tracing_subscriber::registry());
        let _sub = tracing::subscriber::set_default(sub.clone());
        let outer = tracing::info_span!("policy_work_span");
        let expected_id = outer.id().expect("registry assigns span id");

        let out = reg.call(&hub, &caller, "span_tool", json!({})).instrument(outer).await.unwrap();
        assert_eq!(out["ok"], true);
        let (seen_name, seen_id) = seen.lock().unwrap().clone().expect("handler ran inside a span");
        assert_eq!(seen_name, "execute_tool");
        let child_id = seen_id.expect("execute_tool span id");
        let parent_id = sub.span(&child_id).and_then(|s| s.parent().map(|p| p.id()));
        assert_eq!(
            parent_id,
            Some(expected_id),
            "spawned policy work task must inherit the caller's outer tracing span through execute_tool"
        );
    }

    #[tokio::test]
    async fn anonymous_local_callers_refused_fail_closed_when_second_org_exists() {
        let reg = crate::builtin_registry();

        for enforce_auth in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = ua_core::Config::for_home(dir.path());
            cfg.enforce_auth = enforce_auth;
            cfg.human_identities = vec!["operator".into()];
            let hub = crate::Hub::in_memory(cfg).unwrap();

            // 1. Single-organization parity (`default` only): both Stdio and Cli local callers succeed.
            for transport in [ua_core::identity::Transport::Stdio, ua_core::identity::Transport::Cli] {
                let local = ua_core::Caller::local("local", transport);
                reg.call(&hub, &local, "task_list", json!({})).await.expect("single-org read succeeds");
                reg.call(&hub, &local, "task_add", json!({ "title": format!("single-org {transport:?}") }))
                    .await
                    .expect("single-org write succeeds");
                let read_ok = reg
                    .run_read(&hub, &local, "task_list", json!({}), |_c, _a| async {
                        Ok(json!({ "ok": true }))
                    })
                    .await
                    .expect("single-org run_read succeeds");
                assert_eq!(read_ok["ok"], true);
            }

            // 2. Insert a second active organization `org-b`: anonymous callers fail closed immediately.
            hub.db()
                .write(|tx| {
                    tx.execute(
                        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                         VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();

            for transport in [ua_core::identity::Transport::Stdio, ua_core::identity::Transport::Cli] {
                let local = ua_core::Caller::local("local", transport);
                for (tool, args) in [("task_list", json!({})), ("task_add", json!({ "title": "blocked" }))] {
                    let err = reg
                        .call(&hub, &local, tool, args)
                        .await
                        .expect_err("anonymous local caller must be refused with second org active");
                    assert_eq!(
                        err.reason_code(),
                        Some("auth_required_multi_org"),
                        "enforce_auth={enforce_auth} transport={transport:?} tool={tool}: {err:?}"
                    );
                }
                let rr_err = reg
                    .run_read(&hub, &local, "task_list", json!({}), |_c, _a| async { Ok(json!({})) })
                    .await
                    .expect_err("anonymous run_read must be refused with second org active");
                assert_eq!(rr_err.reason_code(), Some("auth_required_multi_org"), "{rr_err:?}");

                let ar_err = reg
                    .approval_request(&hub, &local, "task_add", json!({ "title": "blocked" }))
                    .await
                    .expect_err("anonymous approval_request must be refused with second org active");
                assert_eq!(ar_err.reason_code(), Some("auth_required_multi_org"), "{ar_err:?}");
            }

            // Authenticated callers in org A and org B (and hub system jobs) still succeed.
            let authed_a = ua_core::Caller {
                label: "builder-a".into(),
                kind: ua_core::ActorKind::Agent,
                profile: ua_core::Profile::Developer,
                enforce_profile: true,
                session_key: Some("s-a".into()),
                transport: ua_core::identity::Transport::Mcp,
                org_id: ua_core::DEFAULT_ORG.into(),
                principal_kind: None,
                principal_id: None,
                oauth: None,
            };
            let authed_b = ua_core::Caller {
                label: "builder-b".into(),
                org_id: "org-b".into(),
                session_key: Some("s-b".into()),
                ..authed_a.clone()
            };
            let human_a = ua_core::Caller {
                label: "operator".into(),
                kind: ua_core::ActorKind::Human,
                profile: ua_core::Profile::Operator,
                enforce_profile: false,
                transport: ua_core::identity::Transport::Cli,
                ..authed_a.clone()
            };
            for caller in [&authed_a, &authed_b, &human_a, &ua_core::Caller::system()] {
                reg.call(&hub, caller, "task_list", json!({})).await.unwrap_or_else(|e| {
                    panic!("authenticated caller {} ({}) failed: {e:?}", caller.label, caller.org_id)
                });
            }

            // 3. Suspending `org-b` still refuses anonymous local callers (active or suspended).
            hub.db()
                .write(|tx| {
                    tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = 'org-b'", [])?;
                    Ok(())
                })
                .unwrap();
            let err = reg
                .call(
                    &hub,
                    &ua_core::Caller::local("local", ua_core::identity::Transport::Stdio),
                    "task_list",
                    json!({}),
                )
                .await
                .expect_err("anonymous local caller must stay refused when second org is suspended");
            assert_eq!(err.reason_code(), Some("auth_required_multi_org"), "{err:?}");

            // 4. Missing/unreadable `orgs` table fails closed.
            hub.db()
                .write(|tx| {
                    tx.execute_batch("ALTER TABLE orgs RENAME TO orgs_unreadable;")?;
                    Ok(())
                })
                .unwrap();
            let err = reg
                .call(
                    &hub,
                    &ua_core::Caller::local("local", ua_core::identity::Transport::Cli),
                    "task_list",
                    json!({}),
                )
                .await
                .expect_err("anonymous local caller must fail closed when orgs table is missing");
            assert_eq!(err.reason_code(), Some("auth_required_multi_org"), "{err:?}");
        }
    }

    #[tokio::test]
    async fn finish_cancellable_preserves_handler_result_completed_before_abort() {
        use std::sync::Arc;

        use serde_json::Value;

        use super::{Registry, tool};

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path);
        let hub = crate::Hub::in_memory(cfg).unwrap();

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));
        let mut reg = Registry::default();
        reg.add(tool("fast_reserved_tool", "returns immediately", move |_ctx, _: Value| {
            let done_tx = done_tx.clone();
            async move {
                if let Some(tx) = done_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                Ok(json!({ "kept": 42 }))
            }
        }));

        let caller = ua_core::Caller::local("builder-1", ua_core::identity::Transport::Cli);
        let deferred = reg.start_deferred(&hub, &caller, "fast_reserved_tool", json!({})).await.unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut fut = Box::pin(deferred.finish_cancellable(cancel.clone()));

        // Poll once so `finish_cancellable` spawns the policy-reserved work task
        // and enters the `tokio::select!`.
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let first = fut.as_mut().poll(&mut cx);
        assert!(first.is_pending(), "initial poll should spawn handler and park");

        // Wait until the spawned task has finished producing `Ok({ kept: 42 })`.
        done_rx.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Now cancel BEFORE polling `fut` again: because `select!` is `biased;`
        // with `cancel.cancelled()` first, it deterministically enters the cancel
        // branch, calls `handle.abort()`, and awaits `handle`. Because the task
        // already finished, `finish_cancellable` MUST preserve `Ok({ kept: 42 })`
        // and record `outcome = 'ok'` in `tool_calls`.
        cancel.cancel();
        let outcome = fut.await.expect("completed handler result must not be overwritten with cancelled");
        let val = outcome.expect("handler returned Ok");
        assert_eq!(val["kept"], 42);

        let recorded_outcome: String = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT outcome FROM tool_calls WHERE tool = 'fast_reserved_tool' ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(
            recorded_outcome, "ok",
            "tool_calls must record 'ok' rather than 'cancelled' when handler finished before abort"
        );
    }
}

/// The registry refuses a caller whose organization `orgs` does not hold
/// before any tool runs ([`require_caller_org`]), so the tenant tests that go
/// through [`Registry::call`] stop there. These run handlers directly,
/// bypassing the registry, to prove each family's own guard stays behind
/// it: the family's `require_org` (with its own wording, including on a
/// write that inserts nothing, which the trigger cannot see) and the
/// `org_exists` insert trigger on a raw insert.
#[cfg(test)]
mod family_org_guards {
    use serde_json::{Value, json};
    use ua_core::{ActorKind, Caller, Config, Profile, UaResult, identity::Transport};

    use super::ToolCtx;
    use crate::Hub;

    const GHOST: &str = "org-ghost-not-real";

    fn ghost() -> Caller {
        Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: Profile::Operator,
            enforce_profile: false,
            session_key: Some("builder-1-s".into()),
            transport: Transport::Mcp,
            org_id: GHOST.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        }
    }

    /// The tool's handler alone: no admission, organization check, grant,
    /// policy, gate or `tool_calls` row.
    async fn handler_only(hub: &Hub, tool: &str, args: Value) -> UaResult<Value> {
        let reg = crate::builtin_registry_shared();
        let def = reg.get(tool).unwrap_or_else(|| panic!("no tool {tool}"));
        (def.handler)(ToolCtx { hub: hub.clone(), caller: ghost(), resolved_profile: None }, args).await
    }

    fn count(hub: &Hub, sql: &str) -> i64 {
        hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    }

    #[tokio::test]
    async fn each_familys_own_guard_refuses_an_unknown_organization_behind_the_registry() {
        let hub = Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap();
        let unknown = format!("unknown organization {GHOST:?}");
        for (tool, args, wording) in [
            ("task_add", json!({ "title": "fake task" }), "no task was changed"),
            (
                "plan_manage",
                json!({ "action": "create", "params": { "goal": "fake plan", "steps": ["one"] } }),
                "no plan was changed",
            ),
            ("routine_add", json!({ "title": "fake routine", "trigger": "api" }), "no routine was changed"),
            // A pause or a delete inserts nothing, so only the family's
            // guard sees it.
            ("routine_pause", json!({ "routine_id": 1 }), "no routine was changed"),
            (
                "plan_manage",
                json!({ "action": "delete", "params": { "plan_id": "fake-plan" } }),
                "no plan was changed",
            ),
        ] {
            let e = handler_only(&hub, tool, args).await.unwrap_err();
            assert!(e.to_string().contains(&format!("{unknown}; {wording}")), "{tool}: {e:?}");
            assert!(!e.to_string().contains("nothing ran and nothing was written"), "{tool}: {e:?}");
        }
        for table in ["tasks", "plans", "routines"] {
            assert_eq!(count(&hub, &format!("SELECT COUNT(*) FROM {table} WHERE org_id = '{GHOST}'")), 0);
        }
        assert_eq!(count(&hub, "SELECT COUNT(*) FROM tool_calls"), 0);

        // The insert trigger stays behind both.
        let e = hub
            .db()
            .write(|tx| {
                tx.execute("INSERT INTO tasks (org_id, title) VALUES (?1, 'fake task')", [GHOST])?;
                Ok(())
            })
            .unwrap_err();
        assert!(e.to_string().contains("unknown organization"), "{e:?}");
        assert_eq!(count(&hub, &format!("SELECT COUNT(*) FROM tasks WHERE org_id = '{GHOST}'")), 0);
    }

    #[tokio::test]
    async fn spawned_scope_and_session_grant_strip_narrow_approval_resolve() {
        let hub = Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap();
        // Seed an active org-b member in approval_roles so that a missing-fence
        // caller cannot succeed even when the database says the member is eligible.
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, approval_roles, created_at) \
                     VALUES ('org-b', 'org-b', 'Org B', '[\"approver\",\"developer\"]', '[\"org_owner\",\"member\"]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO users (id, status, bootstrap, created_at) \
                     VALUES ('u-member', 'active', 0, '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES ('org-b', 'u-member', 'b-member', 'member', 'operator', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let fence = crate::people::UiSessionFence {
            id_hash: "sess-1".into(),
            generation: 1,
            user_id: "u-member".into(),
            org_id: "org-b".into(),
            narrow_approval_resolve: true,
            direct_owner_dispatch_self_approve: false,
        };
        let caller = Caller {
            label: "b-member".into(),
            kind: ActorKind::Person,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: "org-b".into(),
            principal_kind: Some(ua_core::PrincipalKind::User),
            principal_id: Some("u-member".into()),
            oauth: None,
        };
        let ui_caller = Caller { transport: Transport::Ui, ..caller.clone() };

        // 0. Without a `UI_SESSION` fence (neither HTTP nor UI transport),
        //    `resolve_effective_with_catalog` must fail closed without reading DB.
        assert!(
            !hub.allows_tool(&caller, "approval_resolve"),
            "missing UI_SESSION fence must refuse on Transport::Http"
        );
        assert!(
            !hub.allows_tool(&ui_caller, "approval_resolve"),
            "missing UI_SESSION fence must refuse on Transport::Ui"
        );

        crate::people::scope_ui_session(Some(fence), async {
            // 1. Live browser session scope grants ephemeral `approval_resolve`
            //    only — other `DEVELOPER_DENIED_TOOLS` stay denied.
            assert!(hub.allows_tool(&caller, "approval_resolve"));
            for denied in
                ["profile_definition_list", "dispatch_kill_switch", "budget_override_revoke", "routine_add"]
            {
                assert!(!hub.allows_tool(&caller, denied), "must not widen to {denied}");
            }

            // 2. Spawned / deferred call scope strips `narrow_approval_resolve`,
            //    also for a direct call's own handler.
            let scope = super::SpawnedCallScope::capture_for_call(0);
            let spawned_allows =
                scope.run(None, async { hub.allows_tool(&caller, "approval_resolve") }).await;
            assert!(!spawned_allows, "spawned call must not inherit narrow_approval_resolve");

            // 3. A `uas_` session credential (`SessionGrant`) never receives it
            //    even if a UI session fence were somehow in scope.
            let grant = std::sync::Arc::new(crate::grant::SessionGrant {
                tools: std::collections::BTreeSet::new(),
                credential_id: "0123456789abcdef".into(),
                binding: crate::grant::GrantBinding::NodeItem { item_id: "item-1".into() },
                task_id: None,
            });
            let grant_allows =
                crate::grant::scope(Some(grant), async { hub.allows_tool(&caller, "approval_resolve") })
                    .await;
            assert!(!grant_allows, "session grant must never receive narrow_approval_resolve");

            // 4. An OAuth caller (`caller.oauth.is_some()`) never receives it
            //    even if a future OAuth flow bound a `PrincipalKind::User` and
            //    a UI session fence were somehow in scope.
            let oauth_caller = Caller {
                oauth: Some(Box::new(ua_core::CallerOAuth {
                    grant_id: "fam-1".into(),
                    grant_digest: "0".repeat(64),
                    client_id: "cli-1".into(),
                })),
                ..caller.clone()
            };
            assert!(
                !hub.allows_tool(&oauth_caller, "approval_resolve"),
                "OAuth caller must never receive narrow_approval_resolve"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn spawned_and_nested_calls_strip_direct_owner_dispatch_self_approve() {
        let fence = crate::people::UiSessionFence {
            id_hash: "sess-owner".into(),
            generation: 1,
            user_id: "u-owner".into(),
            org_id: ua_core::DEFAULT_ORG.into(),
            narrow_approval_resolve: false,
            direct_owner_dispatch_self_approve: true,
        };
        crate::people::scope_ui_session(Some(fence), async {
            assert!(
                crate::people::current_ui_session().is_some_and(|f| f.direct_owner_dispatch_self_approve),
                "top-level cookie scope carries direct_owner_dispatch_self_approve"
            );

            // The task that runs a direct call's own handler keeps the capability;
            // a nested call's task and a cancellable call's task lose it.
            for (scope, kept, case) in [
                (super::SpawnedCallScope::capture_for_call(0), true, "direct call"),
                (super::SpawnedCallScope::capture_for_call(1), false, "nested call"),
                (super::SpawnedCallScope::capture_with_cancel(None), false, "cancellable call"),
            ] {
                let cap = scope
                    .run(None, async {
                        crate::people::current_ui_session()
                            .is_some_and(|f| f.direct_owner_dispatch_self_approve)
                    })
                    .await;
                assert_eq!(cap, kept, "{case}");
            }

            // Direct depth-0 calls preserve it, while any nested call (`depth > 0`) loses it.
            let (direct_cap, nested_cap) = super::scope_handler_call(0, async {
                let d =
                    crate::people::current_ui_session().is_some_and(|f| f.direct_owner_dispatch_self_approve);
                let n = super::scope_handler_call(super::current_call_depth(), async {
                    crate::people::current_ui_session().is_some_and(|f| f.direct_owner_dispatch_self_approve)
                })
                .await;
                (d, n)
            })
            .await;
            assert!(direct_cap, "direct depth-0 call preserves capability");
            assert!(!nested_cap, "nested call (depth > 0) must strip capability");
        })
        .await;
    }
}
