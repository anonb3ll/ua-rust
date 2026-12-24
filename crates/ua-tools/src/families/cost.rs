//! The cost ledger tools (`docs/cost-ledger.md` §8, slice S1, task #3077):
//! `cost_record` appends one spend event, `cost_rollup` totals spend.
//!
//! The domain (money parsing, classes, the write transaction, rollups) is
//! `ua-cost`; this family decides who the caller is and what it may see.
//!
//! - **Attribution is the verified caller's.** A row's `principal_kind`,
//!   `principal_id` and `agent_label` come from the caller: its verified
//!   principal ([`ua_core::Caller::principal`]) and label. A caller whose
//!   credential names no principal id (stdio, an unauthenticated local
//!   caller, the CLI) is recorded as `principal_kind` `user` when it is a
//!   verified person and `agent` otherwise, with its label as
//!   `principal_id`. Only an operator of the caller's organization
//!   (`ua_org::authz::holds_org_operator`: the hub operator in the default
//!   organization, the organization's owner in any other) may name another
//!   principal, and only an operator may record `source: "manual_reconcile"`.
//! - **A run is fenced to its principal.** A `run_id` that already has a row
//!   of another principal in the organization is refused (`run_fenced`)
//!   unless the caller is an operator; the check is judged against the
//!   principal the row is attributed to and runs in the insert's
//!   transaction. S1 has no executor authority, so only an operator may
//!   write into another principal's run.
//! - **Reads are the caller's own.** `cost_rollup` reads the caller's
//!   organization only, and a caller that is not an operator sees only the
//!   rows of its own principal.
//! - Money is integer micro-USD in every reply; `cost_usd` is the one money
//!   argument (a decimal string, or a finite non-negative number).

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Caller, UaError, UaResult};
use ua_cost::{
    Billing, BudgetScope, GroupBy, NewEvent, NewOverride, Principal, Rounding, RunFence, Source, Tokens,
};
use ua_store::{WriteTx, cost_events};

use crate::approvals::{self, GateOutcome};
use crate::registry::{Registry, ToolCtx, tool};

pub use ua_cost::schema::{SCHEMA, TENANT_PART};
pub use ua_cost::usage;
pub use ua_cost::{
    HarnessKind, ParsedUsage, StreamUsageParser, Window, format_microusd, microusd_decimal_string,
};

/// Tool name of the always-gated budget override request (`docs/cost-ledger.md` §7.3).
pub(crate) const OVERRIDE_REQUEST_TOOL: &str = "budget_override_request";

/// A USD amount: a decimal string (`"0.0125"`, exact) or a finite
/// non-negative JSON number (parsed by its shortest decimal form).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum UsdAmount {
    /// An exact decimal string, e.g. `"0.0125"`.
    Decimal(String),
    /// A JSON number, e.g. `0.0125`.
    Number(f64),
}

impl UsdAmount {
    fn microusd(&self, rounding: Rounding) -> UaResult<i64> {
        match self {
            UsdAmount::Decimal(s) => ua_cost::parse_usd(s, rounding),
            UsdAmount::Number(n) => ua_cost::parse_usd_f64(*n, rounding),
        }
    }
}

/// Where a usage report came from.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceArg {
    ExecutorParsed,
    HarnessReported,
    GatewayReported,
    ManualReconcile,
}

impl From<SourceArg> for Source {
    fn from(s: SourceArg) -> Self {
        match s {
            SourceArg::ExecutorParsed => Source::ExecutorParsed,
            SourceArg::HarnessReported => Source::HarnessReported,
            SourceArg::GatewayReported => Source::GatewayReported,
            SourceArg::ManualReconcile => Source::ManualReconcile,
        }
    }
}

/// How the spend is billed.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BillingArg {
    Api,
    Subscription,
    Local,
    Unknown,
}

impl From<BillingArg> for Billing {
    fn from(b: BillingArg) -> Self {
        match b {
            BillingArg::Api => Billing::Api,
            BillingArg::Subscription => Billing::Subscription,
            BillingArg::Local => Billing::Local,
            BillingArg::Unknown => Billing::Unknown,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordArgs {
    /// Required, unique per organization (1-256 printable characters).
    /// Replaying a key with the identical payload returns the original ids
    /// with duplicate=true; with a different payload it is refused
    /// (idempotency_conflict). Namespace keys by principal and run, e.g.
    /// `<principal_id>:<run_id>:<attempt>`.
    pub idempotency_key: String,
    /// executor_parsed | harness_reported | gateway_reported |
    /// manual_reconcile (operator only).
    pub source: SourceArg,
    /// api | subscription | local | unknown. Once any event of a run is
    /// billed api, the run stays api.
    pub billing: BillingArg,
    /// The run the spend belongs to (letters, digits and `. _ : -`, up to 128
    /// characters). Omit for a standalone event, counted as a run of its own.
    /// A run id already used by another principal of the organization is
    /// refused (run_fenced) unless the caller is an operator; prefix run ids
    /// with your principal id to keep them yours.
    #[serde(default)]
    pub run_id: Option<String>,
    /// A task of the caller's organization.
    #[serde(default)]
    pub task_id: Option<i64>,
    /// The session the spend belongs to (letters, digits and `. _ : -`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// The attempt within the run (default 1).
    #[serde(default)]
    pub attempt: Option<i64>,
    /// Provider name, e.g. `anthropic` (letters, digits and `. _ : @ / + -`).
    #[serde(default)]
    pub provider: Option<String>,
    /// Model name (letters, digits and `. _ : @ / + -`).
    #[serde(default)]
    pub model: Option<String>,
    /// Input tokens (default 0, never negative).
    #[serde(default)]
    pub input_tokens: Option<i64>,
    /// Output tokens (default 0, never negative).
    #[serde(default)]
    pub output_tokens: Option<i64>,
    /// Cache-read tokens (default 0, never negative).
    #[serde(default)]
    pub cache_read_tokens: Option<i64>,
    /// Cache-write tokens (default 0, never negative).
    #[serde(default)]
    pub cache_write_tokens: Option<i64>,
    /// Reasoning tokens (default 0, never negative).
    #[serde(default)]
    pub reasoning_tokens: Option<i64>,
    /// The spend in US dollars: a decimal string such as "0.0125" (exact) or
    /// a finite non-negative number. Stored as integer micro-USD; more than
    /// six decimal places round up. Omit when the dollar figure is unknown:
    /// the event is then recorded incomplete (never $0) on api or unknown
    /// billing.
    #[serde(default)]
    pub cost_usd: Option<UsdAmount>,
    /// false when the dollar figure may be partial (a cut-short run, a
    /// harness that prints tokens only). Default true. Once any event of a
    /// run is incomplete, the run stays incomplete.
    #[serde(default)]
    pub cost_complete: Option<bool>,
    /// Operator only: the kind of the principal to attribute the spend to
    /// (agent, node, user). With principal_id and agent_label.
    #[serde(default)]
    pub principal_kind: Option<String>,
    /// Operator only: the principal's stable id. With principal_kind and
    /// agent_label.
    #[serde(default)]
    pub principal_id: Option<String>,
    /// Operator only: the principal's label. With principal_kind and
    /// principal_id.
    #[serde(default)]
    pub agent_label: Option<String>,
}

/// Optional measured spend passed on `task_update(run_usage = ...)`
/// (`#3249` item (b)): recorded atomically into `cost_events`
/// (`source = "harness_reported"`) in the same write transaction, with no
/// schema change.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskRunUsageArgs {
    /// `api`, `subscription`, `local`, or `unknown` (default `unknown`;
    /// billing is never inferred).
    #[serde(default)]
    pub billing: Option<BillingArg>,
    /// Optional provider name (letters, digits and `. _ : @ / + -`).
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional model name (letters, digits and `. _ : @ / + -`).
    #[serde(default)]
    pub model: Option<String>,
    /// Input tokens (default 0, never negative).
    #[serde(default)]
    pub input_tokens: Option<i64>,
    /// Output tokens (default 0, never negative).
    #[serde(default)]
    pub output_tokens: Option<i64>,
    /// Cache-read tokens (default 0, never negative).
    #[serde(default)]
    pub cache_read_tokens: Option<i64>,
    /// Cache-write tokens (default 0, never negative).
    #[serde(default)]
    pub cache_write_tokens: Option<i64>,
    /// Reasoning tokens (default 0, never negative).
    #[serde(default)]
    pub reasoning_tokens: Option<i64>,
    /// Spend in US dollars: a decimal string (exact) or a finite non-negative
    /// number. Stored as integer micro-USD; omitted records incomplete on
    /// `api` or `unknown` billing.
    #[serde(default)]
    pub cost_usd: Option<UsdAmount>,
    /// `false` when the dollar figure may be partial. Default `true`.
    #[serde(default)]
    pub cost_complete: Option<bool>,
    /// Optional run id; falls back to the task's `current_run_id` when omitted.
    #[serde(default)]
    pub run_id: Option<String>,
    /// Optional session id.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Attempt within the run (default 1).
    #[serde(default)]
    pub attempt: Option<i64>,
    /// Optional idempotency key unique per organization; defaults to a key
    /// derived from `task_update`'s `idempotency_key` or the task revision.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Validated `task_update(run_usage = ...)` payload ready to record inside the
/// task update's write transaction.
pub(crate) struct PreparedTaskUsage {
    ev: NewEvent,
    explicit_key: bool,
    is_operator: bool,
    originator: String,
    now: jiff::Timestamp,
}

/// Result of recording `run_usage` inside `task_update`.
pub(crate) struct TaskUsageOutcome {
    pub cost_event_id: String,
    pub ledger_ulid: String,
    pub duplicate: bool,
    pub budget_warnings: Vec<Value>,
    pub budget_stop: bool,
}

/// The rollup dimension.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupByArg {
    Org,
    Agent,
    Task,
    Session,
    Run,
    Provider,
    Model,
    Billing,
}

impl From<GroupByArg> for GroupBy {
    fn from(g: GroupByArg) -> Self {
        match g {
            GroupByArg::Org => GroupBy::Org,
            GroupByArg::Agent => GroupBy::Agent,
            GroupByArg::Task => GroupBy::Task,
            GroupByArg::Session => GroupBy::Session,
            GroupByArg::Run => GroupBy::Run,
            GroupByArg::Provider => GroupBy::Provider,
            GroupByArg::Model => GroupBy::Model,
            GroupByArg::Billing => GroupBy::Billing,
        }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RollupArgs {
    /// org (default) | agent | task | session | run | provider | model |
    /// billing. billing groups each run by its effective billing.
    #[serde(default)]
    pub group_by: Option<GroupByArg>,
    /// Window start, RFC 3339, inclusive (second precision). Default: the
    /// first instant of the current UTC month.
    #[serde(default)]
    pub since: Option<String>,
    /// Window end, RFC 3339, exclusive (second precision). Default: the first
    /// instant of the next UTC month.
    #[serde(default)]
    pub until: Option<String>,
    /// Optional task id in your organization to restrict the rollup to that
    /// task (or its mission/epic subtree when `include_descendants` is true).
    #[serde(default)]
    pub task_id: Option<i64>,
    /// When true with `task_id`, include `task_id` and all of its descendant
    /// tasks in your organization (`parent_id` subtree).
    #[serde(default)]
    pub include_descendants: bool,
}

/// Whether `caller` is an operator of its own organization: the hub
/// operator in the default organization, the organization's owner in any
/// other ([`ToolCtx::org_operator`]). A failed membership read is an error,
/// never a narrower answer.
fn operator(ctx: &ToolCtx) -> UaResult<bool> {
    ctx.org_operator(&ctx.caller.org_id)
}

/// Re-check [`operator`] on the writing transaction, for a write that relied
/// on it: a membership changed since the first check acts no more.
fn still_operator(
    tx: &rusqlite::Connection,
    cfg: &ua_core::Config,
    caller: &Caller,
    what: &str,
) -> UaResult<()> {
    if ua_org::authz::holds_org_operator(tx, cfg, caller, &caller.org_id)? {
        return Ok(());
    }
    Err(operator_required(what))
}

/// The principal a caller's own spend is attributed to (see the module
/// docs for the fallback when the credential names no principal id).
fn own_principal(caller: &Caller) -> Principal {
    match caller.principal() {
        Some((kind, id)) => {
            Principal { kind: kind.as_str().to_string(), id: id.to_string(), label: caller.label.clone() }
        }
        None => Principal {
            kind: if ua_org::authz::person(caller) { "user" } else { "agent" }.to_string(),
            id: caller.label.clone(),
            label: caller.label.clone(),
        },
    }
}

fn trimmed(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn operator_required(what: &str) -> UaError {
    UaError::denied(
        "operator_authorization_required",
        format!("{what} needs an operator (a verified human) of this organization; nothing was written"),
    )
}

/// Atomically raise a run-scoped halt in `dispatch_run_halts`, cancel all
/// queued-but-not-started `node_dispatch` items for `(org, run_id)` in the same
/// `BEGIN IMMEDIATE` write transaction, and emit deduplicated
/// `agent.budget.run_stop` once per `(org_id, budget_name, run_id, period_key)`
/// (`docs/cost-ledger.md` §§5, 7.1).
pub(crate) fn halt_run_for_budget(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    run_id: &str,
    crossed: &[&ua_cost::BudgetEvaluation],
    now: jiff::Timestamp,
    originator: &str,
) -> UaResult<bool> {
    let Some(first) = crossed.first() else {
        return Ok(false);
    };
    let now_str = ua_core::time::format_ts(now);
    let reason = format!("budget_exceeded:{}", first.budget_name);
    ua_store::dispatch_halt::raise_run_halt(tx, org, run_id, &reason, originator, &now_str)?;
    let queued = ua_store::dispatch_halt::queued_node_items_for_run(tx, org, run_id)?;
    for item_id in queued {
        crate::families::node_queue::cancel_item(tx, org, &item_id, originator, &reason)?;
    }
    for eval in crossed {
        ua_cost::emit_run_stop_if_needed(tx, eval, run_id, "run", originator)?;
    }
    Ok(true)
}

async fn record(ctx: ToolCtx, a: RecordArgs) -> UaResult<Value> {
    let is_operator = operator(&ctx)?;
    let source = Source::from(a.source);
    if source == Source::ManualReconcile && !is_operator {
        return Err(operator_required("source manual_reconcile"));
    }
    let named = [trimmed(a.principal_kind), trimmed(a.principal_id), trimmed(a.agent_label)];
    let principal = match named {
        [None, None, None] => own_principal(&ctx.caller),
        _ if !is_operator => return Err(operator_required("attributing spend to another principal")),
        [Some(kind), Some(id), Some(label)] => {
            if !matches!(kind.as_str(), "agent" | "node" | "user") {
                return Err(UaError::invalid("principal_kind must be agent, node or user"));
            }
            Principal { kind, id, label }
        }
        _ => {
            return Err(UaError::invalid("principal_kind, principal_id and agent_label go together"));
        }
    };
    let cost_microusd = a.cost_usd.as_ref().map(|c| c.microusd(Rounding::Up)).transpose()?;
    let ev = NewEvent {
        org_id: ctx.caller.org_id.clone(),
        principal,
        run_id: trimmed(a.run_id),
        task_id: a.task_id,
        session_id: trimmed(a.session_id),
        attempt: a.attempt.unwrap_or(1),
        idempotency_key: a.idempotency_key,
        source,
        billing: a.billing.into(),
        provider: a.provider.unwrap_or_default().trim().to_string(),
        model: a.model.unwrap_or_default().trim().to_string(),
        tokens: Tokens {
            input: a.input_tokens.unwrap_or(0),
            output: a.output_tokens.unwrap_or(0),
            cache_read: a.cache_read_tokens.unwrap_or(0),
            cache_write: a.cache_write_tokens.unwrap_or(0),
            reasoning: a.reasoning_tokens.unwrap_or(0),
        },
        cost_microusd,
        cost_complete: a.cost_complete.unwrap_or(true),
    };
    ev.validate()?;
    let budgets = crate::policy::loaded_budgets(ctx.hub.cfg())?;
    let originator = ctx.caller.label.clone();
    let fence = if is_operator { RunFence::Waived } else { RunFence::Enforced };
    let now = jiff::Timestamp::now();
    let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
    let (rec, budget_warnings, budget_stop) = ctx
        .hub
        .db()
        .write_async(move |tx| {
            if is_operator {
                still_operator(tx, &cfg, &caller, "recording spend with operator authority")?;
            }
            let rec = ua_cost::record(tx, &ev, &originator, fence)?;
            let mut warnings = Vec::new();
            let mut stopped = false;
            if !rec.duplicate && !budgets.is_empty() {
                let evals = ua_cost::evaluate_matching_budgets(
                    tx,
                    &budgets,
                    &ev.org_id,
                    &ev.principal.id,
                    &ev.principal.label,
                    ev.task_id,
                    now,
                )?;
                for eval in &evals {
                    if eval.state != ua_cost::BudgetState::Ok {
                        let ulid = ua_cost::emit_warning_if_needed(tx, eval, &originator)?;
                        warnings.push(eval.to_warning_json(ulid.as_deref()));
                    }
                }
                if let Some(ref run_id) = ev.run_id {
                    let crossed: Vec<&ua_cost::BudgetEvaluation> = evals
                        .iter()
                        .filter(|e| e.action == ua_cost::BudgetAction::Block && e.is_exhausted())
                        .collect();
                    if !crossed.is_empty() {
                        stopped = halt_run_for_budget(tx, &ev.org_id, run_id, &crossed, now, &originator)?;
                    }
                }
            }
            Ok((rec, warnings, stopped))
        })
        .await?;
    Ok(json!({
        "ok": true,
        "cost_event_id": rec.cost_event_id,
        "ledger_ulid": rec.ledger_ulid,
        "duplicate": rec.duplicate,
        "budget_warnings": budget_warnings,
        "budget_stop": if budget_stop { json!(true) } else { Value::Null },
    }))
}

/// Validate `task_update(run_usage = ...)` before opening the write
/// transaction. Refuses callers whose profile does not allow `cost_record`
/// (e.g. `reviewer`) and evaluates any `policy.yaml` / `approval_tools` gate
/// on `cost_record` (failing closed) so `task_update` never bypasses
/// cost-ledger policy.
pub(crate) async fn prepare_task_run_usage(
    ctx: &ToolCtx,
    task_id: i64,
    a: &TaskRunUsageArgs,
) -> UaResult<PreparedTaskUsage> {
    if !ctx.allows_tool("cost_record") {
        return Err(UaError::denied(
            "profile_denied",
            "recording run_usage on task_update requires a profile that allows cost_record",
        ));
    }
    let is_operator = operator(ctx)?;
    let cost_microusd = a.cost_usd.as_ref().map(|c| c.microusd(Rounding::Up)).transpose()?;
    let explicit_key = a.idempotency_key.is_some();
    let idempotency_key =
        a.idempotency_key.clone().unwrap_or_else(|| format!("task_update:{task_id}:pending"));
    let ev = NewEvent {
        org_id: ctx.caller.org_id.clone(),
        principal: own_principal(&ctx.caller),
        run_id: trimmed(a.run_id.clone()),
        task_id: Some(task_id),
        session_id: trimmed(a.session_id.clone()),
        attempt: a.attempt.unwrap_or(1),
        idempotency_key,
        source: Source::HarnessReported,
        billing: a.billing.map(Into::into).unwrap_or(Billing::Unknown),
        provider: a.provider.as_deref().unwrap_or("").trim().to_string(),
        model: a.model.as_deref().unwrap_or("").trim().to_string(),
        tokens: Tokens {
            input: a.input_tokens.unwrap_or(0),
            output: a.output_tokens.unwrap_or(0),
            cache_read: a.cache_read_tokens.unwrap_or(0),
            cache_write: a.cache_write_tokens.unwrap_or(0),
            reasoning: a.reasoning_tokens.unwrap_or(0),
        },
        cost_microusd,
        cost_complete: a.cost_complete.unwrap_or(true),
    };
    ev.validate()?;

    if let Some(path) = ctx.hub.cfg().policy_file.as_deref() {
        let p = crate::policy::load(path).map_err(|reason| {
            UaError::denied("policy_unavailable", format!("policy gate failed closed: {reason}"))
        })?;
        let mut cost_args = json!({
            "task_id": task_id,
            "billing": ev.billing.as_str(),
            "provider": &ev.provider,
            "model": &ev.model,
            "input_tokens": ev.tokens.input,
            "output_tokens": ev.tokens.output,
            "cache_read_tokens": ev.tokens.cache_read,
            "cache_write_tokens": ev.tokens.cache_write,
            "reasoning_tokens": ev.tokens.reasoning,
            "cost_complete": ev.cost_complete,
            "attempt": ev.attempt,
        });
        if let Some(ref r) = ev.run_id {
            cost_args["run_id"] = json!(r);
        }
        if let Some(ref s) = ev.session_id {
            cost_args["session_id"] = json!(s);
        }
        if let Some(m) = ev.cost_microusd {
            cost_args["cost_usd"] = json!(m as f64 / 1_000_000.0);
        }
        let c = ctx.caller.clone();
        let verdict = ctx
            .hub
            .db()
            .read_async(move |conn| {
                Ok(crate::policy::evaluate_routed(conn, &p, &c, "cost_record", &cost_args))
            })
            .await
            .map_err(|e| UaError::denied("policy_unavailable", format!("policy gate failed closed: {e}")))?;
        match verdict {
            Ok(crate::policy::Verdict::Allow) => {}
            Ok(crate::policy::Verdict::RequireApproval(rules)) => {
                return Err(UaError::denied(
                    "approval_required",
                    format!(
                        "recording run_usage requires cost_record, which policy rule(s) {} send through approval; call cost_record itself",
                        rules.join(", ")
                    ),
                ));
            }
            Err(refusal) => return Err(refusal.error),
        }
    }
    if crate::routes::listed(ctx.hub.cfg(), "cost_record") {
        return Err(UaError::denied(
            "approval_required",
            "recording run_usage requires cost_record, which is in approval_tools; call cost_record itself",
        ));
    }

    Ok(PreparedTaskUsage {
        ev,
        explicit_key,
        is_operator,
        originator: ctx.caller.label.clone(),
        now: jiff::Timestamp::now(),
    })
}

/// Record a prepared `task_update(run_usage = ...)` event into `cost_events`
/// inside `task_update`'s write transaction, honoring the run fence, operator
/// membership re-check, and matching budgets.
pub(crate) fn record_task_run_usage(
    tx: &mut WriteTx<'_>,
    cfg: &ua_core::Config,
    caller: &Caller,
    budgets: &[ua_cost::BudgetRule],
    mut prepared: PreparedTaskUsage,
    fallback_run_and_key: (Option<&str>, String),
) -> UaResult<TaskUsageOutcome> {
    let (fallback_run_id, fallback_key) = fallback_run_and_key;
    if prepared.is_operator {
        still_operator(tx, cfg, caller, "recording spend with operator authority")?;
    }
    if prepared.ev.run_id.is_none() {
        prepared.ev.run_id = fallback_run_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    }
    if !prepared.explicit_key {
        prepared.ev.idempotency_key = fallback_key;
    }
    prepared.ev.validate()?;
    let fence = if prepared.is_operator { RunFence::Waived } else { RunFence::Enforced };
    let rec = ua_cost::record(tx, &prepared.ev, &prepared.originator, fence)?;
    let mut warnings = Vec::new();
    let mut stopped = false;
    if !rec.duplicate && !budgets.is_empty() {
        let evals = ua_cost::evaluate_matching_budgets(
            tx,
            budgets,
            &prepared.ev.org_id,
            &prepared.ev.principal.id,
            &prepared.ev.principal.label,
            prepared.ev.task_id,
            prepared.now,
        )?;
        for eval in &evals {
            if eval.state != ua_cost::BudgetState::Ok {
                let ulid = ua_cost::emit_warning_if_needed(tx, eval, &prepared.originator)?;
                warnings.push(eval.to_warning_json(ulid.as_deref()));
            }
        }
        if let Some(ref run_id) = prepared.ev.run_id {
            let crossed: Vec<&ua_cost::BudgetEvaluation> = evals
                .iter()
                .filter(|e| e.action == ua_cost::BudgetAction::Block && e.is_exhausted())
                .collect();
            if !crossed.is_empty() {
                stopped = halt_run_for_budget(
                    tx,
                    &prepared.ev.org_id,
                    run_id,
                    &crossed,
                    prepared.now,
                    &prepared.originator,
                )?;
            }
        }
    }
    Ok(TaskUsageOutcome {
        cost_event_id: rec.cost_event_id,
        ledger_ulid: rec.ledger_ulid,
        duplicate: rec.duplicate,
        budget_warnings: warnings,
        budget_stop: stopped,
    })
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetStatusArgs {
    /// Optional budget name filter.
    #[serde(default)]
    pub budget_name: Option<String>,
    /// Optional task id in your organization (evaluates matching `task` budgets).
    #[serde(default)]
    pub task_id: Option<i64>,
    /// When true with `task_id`, evaluate `task` budgets across `task_id` and
    /// all of its descendant tasks in your organization (`parent_id` subtree).
    #[serde(default)]
    pub include_descendants: bool,
    /// Operator only: inspect `agent` budgets for another principal id.
    #[serde(default)]
    pub principal_id: Option<String>,
    /// Operator only: agent label paired with `principal_id` for glob matching.
    #[serde(default)]
    pub agent_label: Option<String>,
}

/// Scope kind for budget overrides (`docs/cost-ledger.md` §7.3).
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScopeArg {
    Org,
    Agent,
    Task,
}

impl From<BudgetScopeArg> for BudgetScope {
    fn from(s: BudgetScopeArg) -> Self {
        match s {
            BudgetScopeArg::Org => BudgetScope::Org,
            BudgetScopeArg::Agent => BudgetScope::Agent,
            BudgetScopeArg::Task => BudgetScope::Task,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideRequestArgs {
    /// Name of a configured budget rule in `policy.yaml` that applies to your org.
    pub budget_name: String,
    /// `org`, `agent`, or `task` (must match the named budget's scope).
    pub scope_kind: BudgetScopeArg,
    /// Target identifier: `org_id` for `org`, `principal_id` for `agent`, or
    /// canonical decimal `task_id` string (e.g. `"42"`) for `task`.
    pub scope_id: String,
    /// Extra headroom in US dollars (strictly positive; decimal string or number).
    pub extra_usd: UsdAmount,
    /// Override lifetime in seconds (`1..=604800`, max 7 days).
    pub expires_in_seconds: i64,
    /// Why extra headroom is requested (1-500 characters).
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideRevokeArgs {
    /// ULID of the active `budget_overrides` row in your organization.
    pub override_id: String,
}

async fn budget_status(ctx: ToolCtx, a: BudgetStatusArgs) -> UaResult<Value> {
    if a.include_descendants && a.task_id.is_none() {
        return Err(UaError::invalid("include_descendants requires task_id"));
    }
    let budgets = crate::policy::loaded_budgets(ctx.hub.cfg())?;
    let is_op = operator(&ctx)?;
    let own = own_principal(&ctx.caller);
    let target_pid = trimmed(a.principal_id);
    let target_label = trimmed(a.agent_label);
    if (target_pid.is_some() || target_label.is_some()) && !is_op {
        return Err(operator_required("inspecting another principal's budget status"));
    }
    let principal_id = target_pid.unwrap_or_else(|| own.id.clone());
    let agent_label = target_label.unwrap_or_else(|| own.label.clone());
    let budget_filter = trimmed(a.budget_name);
    let org = ctx.caller.org_id.clone();
    let task_id = a.task_id;
    let include_descendants = a.include_descendants;
    let now = jiff::Timestamp::now();

    let filtered: Vec<ua_cost::BudgetRule> = match budget_filter.as_deref() {
        Some(name) => budgets.into_iter().filter(|b| b.name == name).collect(),
        None => budgets,
    };

    let (org_clone, pid_clone, lbl_clone) = (org.clone(), principal_id.clone(), agent_label.clone());
    let evals = ctx
        .hub
        .db()
        .read_async(move |c| {
            if let Some(tid) = task_id
                && !cost_events::task_exists(c, &org_clone, tid)?
            {
                return Err(UaError::not_found(format!("no task with id {tid}")));
            }
            ua_cost::evaluate_matching_budgets_with_descendants(
                c,
                &filtered,
                &org_clone,
                &pid_clone,
                &lbl_clone,
                task_id,
                include_descendants,
                now,
            )
        })
        .await?;

    let items: Vec<Value> = evals.iter().map(ua_cost::BudgetEvaluation::to_status_json).collect();
    let mut out = json!({
        "ok": true,
        "org_id": org,
        "principal_id": principal_id,
        "task_id": task_id,
        "budgets": items,
    });
    if task_id.is_some() {
        out["include_descendants"] = json!(include_descendants);
    }
    Ok(out)
}

async fn budget_override_request(ctx: ToolCtx, a: OverrideRequestArgs) -> UaResult<Value> {
    let budgets = crate::policy::loaded_budgets(ctx.hub.cfg())?;
    let org = ctx.caller.org_id.clone();
    let scope_kind: BudgetScope = a.scope_kind.into();
    let budget_name = a.budget_name.trim().to_string();
    let scope_id = a.scope_id.trim().to_string();
    let reason = a.reason.trim().to_string();
    let extra_microusd = a.extra_usd.microusd(Rounding::Down)?;

    // Validate the named budget exists in policy and matches the caller's org and scope.
    let Some(rule) = budgets.iter().find(|b| b.name == budget_name && b.matches_org(&org)) else {
        return Err(UaError::not_found(format!(
            "no budget named {budget_name:?} applies to organization {org:?}"
        )));
    };
    if rule.scope != scope_kind {
        return Err(UaError::invalid(format!(
            "budget {budget_name:?} has scope '{}', not '{}'",
            rule.scope.as_str(),
            scope_kind.as_str()
        )));
    }
    if rule.limit_microusd.is_none() {
        return Err(UaError::invalid(format!(
            "budget {budget_name:?} has no limit_usd; USD overrides apply only to budgets with limit_usd"
        )));
    }

    let preview = NewOverride {
        org_id: org.clone(),
        budget_name: budget_name.clone(),
        scope_kind,
        scope_id: scope_id.clone(),
        extra_microusd,
        reason: reason.clone(),
        approval_id: 0,
        granted_by_kind: String::new(),
        granted_by_id: String::new(),
        expires_in_seconds: a.expires_in_seconds,
    };
    preview.validate()?;

    // Canonical approval payload bound to exact normalized parameters and org_id.
    let approval_payload = json!({
        "org_id": org,
        "budget_name": budget_name,
        "scope_kind": scope_kind.as_str(),
        "scope_id": scope_id,
        "extra_microusd": extra_microusd,
        "expires_in_seconds": a.expires_in_seconds,
        "reason": reason,
    });

    let cfg = ctx.hub.cfg().clone();
    let caller = ctx.caller.clone();
    let originator = caller.label.clone();
    let now = jiff::Timestamp::now();
    let task_id_opt = if scope_kind == BudgetScope::Task { scope_id.parse::<i64>().ok() } else { None };

    let res = ctx
        .hub
        .db()
        .write_async(move |tx| {
            // Confirm task exists in caller's org BEFORE parking an approval.
            if let Some(tid) = task_id_opt
                && !cost_events::task_exists(tx, &org, tid)?
            {
                return Ok(Err(UaError::not_found(format!("no task with id {tid}"))));
            }
            let approval_id =
                match approvals::gate(tx, &cfg, &caller, OVERRIDE_REQUEST_TOOL, &approval_payload)? {
                    GateOutcome::Pass { approval_id } => approval_id,
                    GateOutcome::Pending { approval_id } => {
                        return Ok(Err(UaError::ApprovalRequired {
                            tool: OVERRIDE_REQUEST_TOOL.into(),
                            approval_id,
                        }));
                    }
                    GateOutcome::Denied { approval_id, reason } => {
                        return Ok(Err(UaError::denied(
                            "approval_denied",
                            format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
                        )));
                    }
                };
            let approved = approvals::get(tx, &org, approval_id)?;
            let granted_by_kind = approved.resolved_by_kind.unwrap_or_else(|| "user".to_string());
            let granted_by_id =
                approved.resolved_by_id.or(approved.resolved_by).unwrap_or_else(|| "operator".to_string());
            let req = NewOverride {
                org_id: org,
                budget_name,
                scope_kind,
                scope_id,
                extra_microusd,
                reason,
                approval_id,
                granted_by_kind,
                granted_by_id,
                expires_in_seconds: a.expires_in_seconds,
            };
            let row = ua_cost::grant_override(tx, &req, now, &originator)?;
            Ok(Ok(row))
        })
        .await??;

    Ok(json!({
        "ok": true,
        "override_id": res.id,
        "org_id": res.org_id,
        "budget_name": res.budget_name,
        "scope_kind": res.scope_kind,
        "scope_id": res.scope_id,
        "extra_microusd": res.extra_microusd,
        "approval_id": res.approval_id,
        "granted_by_kind": res.granted_by_kind,
        "granted_by_id": res.granted_by_id,
        "created_at": res.created_at,
        "expires_at": res.expires_at,
        "ledger_ulid": res.ledger_ulid,
    }))
}

async fn budget_override_revoke(ctx: ToolCtx, a: OverrideRevokeArgs) -> UaResult<Value> {
    if !operator(&ctx)? {
        return Err(operator_required("revoking a budget override"));
    }
    let override_id = a.override_id.trim().to_string();
    if override_id.is_empty() {
        return Err(UaError::invalid("override_id must not be empty"));
    }
    let org = ctx.caller.org_id.clone();
    let originator = ctx.caller.label.clone();
    let now = jiff::Timestamp::now();
    let (row, ledger_ulid) = ctx
        .hub
        .db()
        .write_async({
            let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
            move |tx| {
                still_operator(tx, &cfg, &caller, "revoking a budget override")?;
                ua_cost::revoke_override(tx, &org, &override_id, now, &originator)
            }
        })
        .await?;
    Ok(json!({
        "ok": true,
        "override_id": row.id,
        "org_id": row.org_id,
        "budget_name": row.budget_name,
        "scope_kind": row.scope_kind,
        "scope_id": row.scope_id,
        "revoked_at": row.revoked_at,
        "ledger_ulid": ledger_ulid,
    }))
}

/// An RFC 3339 argument in the storage form (second precision, UTC).
fn window_bound(name: &str, v: Option<&str>) -> UaResult<Option<String>> {
    let Some(v) = v.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(None) };
    ua_core::time::parse_ts(v)
        .map(|ts| Some(ua_core::time::format_ts(ts)))
        .ok_or_else(|| UaError::invalid(format!("{name} must be an RFC 3339 timestamp; got {v:?}")))
}

async fn rollup(ctx: ToolCtx, a: RollupArgs) -> UaResult<Value> {
    if a.include_descendants && a.task_id.is_none() {
        return Err(UaError::invalid("include_descendants requires task_id"));
    }
    let group_by: GroupBy = a.group_by.map_or(GroupBy::Org, Into::into);
    let (month_start, month_end) = ua_cost::month_window(jiff::Timestamp::now());
    let since = window_bound("since", a.since.as_deref())?.unwrap_or(month_start);
    let until = window_bound("until", a.until.as_deref())?.unwrap_or(month_end);
    if since >= until {
        return Err(UaError::invalid(format!("since ({since}) must be before until ({until})")));
    }
    let org = ctx.caller.org_id.clone();
    let own = (!operator(&ctx)?).then(|| own_principal(&ctx.caller));
    let scope = if own.is_some() { "own" } else { "org" };
    let task_id = a.task_id;
    let include_descendants = a.include_descendants;
    let (s, u, o) = (since.clone(), until.clone(), org.clone());
    let (mut out, subtree_ids) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let task_ids = match task_id {
                Some(tid) => {
                    if !cost_events::task_exists(c, &o, tid)? {
                        return Err(UaError::not_found(format!("no task with id {tid}")));
                    }
                    if include_descendants {
                        Some(cost_events::task_subtree_ids(c, &o, tid)?)
                    } else {
                        Some(vec![tid])
                    }
                }
                None => None,
            };
            let who = own.as_ref().map(|p| (p.kind.as_str(), p.id.as_str()));
            let rows = cost_events::window_rows_for_tasks(c, &o, &s, &u, who, task_ids.as_deref())?;
            let facts = cost_events::run_facts_for_tasks(c, &o, &s, &u, who, task_ids.as_deref())?;
            let rolled = ua_cost::rollup(group_by, &rows, &facts)?;
            Ok((rolled, task_ids))
        })
        .await?;
    out["ok"] = json!(true);
    out["org_id"] = json!(org);
    out["group_by"] = json!(group_by.as_str());
    out["since"] = json!(since);
    out["until"] = json!(until);
    out["scope"] = json!(scope);
    if let Some(tid) = task_id {
        out["task_id"] = json!(tid);
        out["include_descendants"] = json!(include_descendants);
        if include_descendants && let Some(ids) = subtree_ids {
            out["subtree_task_ids"] = json!(ids);
        }
    }
    Ok(out)
}

/// Record executor-parsed or node-receipt usage inside the caller's write
/// transaction (`Source::ExecutorParsed`), resolving the agent's stable
/// principal id when registered. Preserves sticky `cost_complete` and sticky
/// `api` billing via `ua_cost::record`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_executor_usage(
    tx: &mut WriteTx<'_>,
    org: &str,
    agent_label: &str,
    run_id: Option<&str>,
    task_id: Option<i64>,
    session_id: Option<&str>,
    attempt: i64,
    idempotency_key: &str,
    parsed: &ParsedUsage,
    originator: &str,
) -> UaResult<ua_cost::Recorded> {
    let principal_id =
        super::agents::holder_id(tx, org, agent_label)?.unwrap_or_else(|| agent_label.to_string());
    let ev = NewEvent {
        org_id: org.to_string(),
        principal: Principal { kind: "agent".into(), id: principal_id, label: agent_label.to_string() },
        run_id: run_id.and_then(usage::sanitize_id),
        task_id: task_id.filter(|&t| t > 0),
        session_id: session_id.and_then(usage::sanitize_id).or_else(|| parsed.session_id.clone()),
        attempt: attempt.max(1),
        idempotency_key: idempotency_key.to_string(),
        source: Source::ExecutorParsed,
        billing: parsed.billing,
        provider: parsed.provider.clone().unwrap_or_default(),
        model: parsed.model.clone().unwrap_or_default(),
        tokens: parsed.tokens,
        cost_microusd: parsed.cost_microusd,
        cost_complete: parsed.cost_complete,
    };
    ev.validate()?;
    // Run inside a SQLite savepoint so a failure after `ledger::append` (e.g.
    // a `cost_events::insert` error) rolls back both the ledger row and its
    // pending broadcast event when the enclosing receipt/executor tx commits
    // best-effort (task #3094).
    tx.savepoint(|tx| ua_cost::record(tx, &ev, originator, RunFence::Enforced))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "cost_record",
            "Record one spend event in the cost ledger: token counts and, when known, the cost in USD \
             (cost_usd, a decimal string or number; stored as integer micro-USD). The row and its \
             agent.cost.recorded ledger event are written in one transaction. idempotency_key is unique per \
             organization: a replay with the identical payload returns the original ids with duplicate=true, \
             a different payload is refused (idempotency_conflict). The spend is attributed to the verified \
             caller; only an operator may name another principal or record source=manual_reconcile. A run_id \
             already used by another principal of the organization is refused (run_fenced) unless the caller \
             is an operator. A run stays incomplete once any of its events is incomplete or unpriced, and stays api-billed once any \
             event is billed api. Returns {cost_event_id, ledger_ulid, duplicate, budget_warnings, \
             budget_stop}.",
            record,
        )
        .family("cost"),
    );
    r.add(
        tool(
            "cost_rollup",
            "Total recorded spend in the caller's organization over [since, until) (default: the current UTC \
             month), grouped by org, agent, task, session, run, provider, model or billing. Optional task_id \
             restricts the rollup to one task (or its mission/epic parent_id subtree when include_descendants \
             is true). A caller that is not an operator sees only its own spend. Each group (and the totals) \
             has events, runs, token counts (including total_tokens = input_tokens + output_tokens; cache \
             and reasoning counts are breakdowns already included in input/output), \
             priced_microusd (integer micro-USD of api-billed runs), unknown_cost_runs, incomplete_runs, \
             cost_complete (false when any run is unpriced or has an event recorded incomplete, whatever its \
             billing) and run counts per class (priced, unknown_cost, subscription, local). A run is its \
             principal and run_id together; classes are decided per run over its whole history.",
            rollup,
        )
        .family("cost")
        .read_only(),
    );
    r.add(
        tool(
            "budget_status",
            "Evaluate configured policy.yaml budgets matching the caller's organization (and optional task_id, \
             include_descendants for mission/epic subtrees, or budget_name; operators may pass \
             principal_id/agent_label). Returns committed_microusd, limit_microusd, effective_limit_microusd, \
             remaining_microusd, committed_tokens, limit_tokens, remaining_tokens, include_descendants, \
             open_run_reserve_microusd, active_override_microusd, uncovered_unknown_runs, \
             uncovered_unknown_microusd, and state (ok | warning | exhausted) per matching budget. Fails \
             closed (policy_unavailable) when policy_file is configured and malformed.",
            budget_status,
        )
        .family("cost")
        .read_only(),
    );
    r.add(
        tool(
            OVERRIDE_REQUEST_TOOL,
            "Request time-bounded extra headroom on a configured budget (max 7 days). Always parks for a \
             one-time human Authority::Operator approval bound to canonical arguments and org_id; replaying \
             after approval consumes the receipt, inserts budget_overrides, and appends \
             agent.budget.override_granted atomically.",
            budget_override_request,
        )
        .family("cost")
        .always_gated()
        .gates_in_handler(),
    );
    r.add(
        tool(
            "budget_override_revoke",
            "Operator only (a human operator, or the organization's owner outside the default \
             organization): revoke an active budget override early in the caller's organization and append \
             agent.budget.override_revoked.",
            budget_override_revoke,
        )
        .family("cost"),
    );
}
