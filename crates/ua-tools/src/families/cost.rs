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
//!   `principal_id`. Only an operator (`ua_org::authz`, `Authority::Operator`
//!   in the caller's organization) may name another principal, and only an
//!   operator may record `source: "manual_reconcile"`.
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
use ua_cost::{Billing, GroupBy, NewEvent, Principal, Rounding, RunFence, Source, Tokens};
use ua_org::authz::{Authority, Authz};
use ua_store::cost_events;

use crate::registry::{Registry, ToolCtx, tool};

pub use ua_cost::schema::{SCHEMA, TENANT_PART};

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
}

/// Whether `caller` is an operator of its own organization.
fn operator(ctx: &ToolCtx) -> bool {
    Authz::new(ctx.hub.cfg()).holds(&ctx.caller, &[Authority::Operator], &ctx.caller.org_id)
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

async fn record(ctx: ToolCtx, a: RecordArgs) -> UaResult<Value> {
    let is_operator = operator(&ctx);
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
    let originator = ctx.caller.label.clone();
    let fence = if is_operator { RunFence::Waived } else { RunFence::Enforced };
    let rec = ctx.hub.db().write_async(move |tx| ua_cost::record(tx, &ev, &originator, fence)).await?;
    Ok(json!({
        "ok": true,
        "cost_event_id": rec.cost_event_id,
        "ledger_ulid": rec.ledger_ulid,
        "duplicate": rec.duplicate,
        // Budget evaluation lands in slices S2 and S3.
        "budget_warnings": [],
        "budget_stop": null,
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
    let group_by: GroupBy = a.group_by.map_or(GroupBy::Org, Into::into);
    let (month_start, month_end) = ua_cost::month_window(jiff::Timestamp::now());
    let since = window_bound("since", a.since.as_deref())?.unwrap_or(month_start);
    let until = window_bound("until", a.until.as_deref())?.unwrap_or(month_end);
    if since >= until {
        return Err(UaError::invalid(format!("since ({since}) must be before until ({until})")));
    }
    let org = ctx.caller.org_id.clone();
    let own = (!operator(&ctx)).then(|| own_principal(&ctx.caller));
    let scope = if own.is_some() { "own" } else { "org" };
    let (s, u, o) = (since.clone(), until.clone(), org.clone());
    let mut out = ctx
        .hub
        .db()
        .read_async(move |c| {
            let who = own.as_ref().map(|p| (p.kind.as_str(), p.id.as_str()));
            let rows = cost_events::window_rows(c, &o, &s, &u, who)?;
            let facts = cost_events::run_facts(c, &o, &s, &u, who)?;
            ua_cost::rollup(group_by, &rows, &facts)
        })
        .await?;
    out["ok"] = json!(true);
    out["org_id"] = json!(org);
    out["group_by"] = json!(group_by.as_str());
    out["since"] = json!(since);
    out["until"] = json!(until);
    out["scope"] = json!(scope);
    Ok(out)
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
             month), grouped by org, agent, task, session, run, provider, model or billing. A caller that is \
             not an operator sees only its own spend. Each group (and the totals) has events, runs, token \
             counts, priced_microusd (integer micro-USD of api-billed runs), unknown_cost_runs, \
             incomplete_runs, cost_complete (false when any run is unpriced or has an event recorded \
             incomplete, whatever its billing) and run counts per class (priced, unknown_cost, \
             subscription, local). A run is its principal and run_id together; classes are decided per run over \
             its whole history.",
            rollup,
        )
        .family("cost")
        .read_only(),
    );
}
