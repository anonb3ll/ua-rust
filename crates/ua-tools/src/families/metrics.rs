//! Declarative metric tools (`docs/metrics.md` §§6–8, task `#3123` Slices 1–3):
//! `metric_list`, `metric_query`, `metric_propose`, `metric_import`,
//! `metric_publish`, and `metric_retire`.
//!
//! All SQL compilation, storage, and execution live in `ua_store::metrics` and
//! `ua_store::metrics_store`. Visibility fences (`EventReader` `CALL_SCOPE` and
//! `cost_events` operator / own-principal scope) and verified-human publication
//! gates (`ua_org::authz::require_org_operator(..., OrgRole::OrgAdmin, ...)`)
//! are enforced here before invoking `ua-store`.

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::time::format_ts;
use ua_core::{Caller, UaError, UaResult};
use ua_org::authz::OrgRole;
use ua_store::metrics::{
    FilterOp, ListFormat, MetricFilter, MetricQueryRequest, MetricScope, TimeGrain, execute_metric_for_org,
    explain_metric_for_org, list_metrics_for_org,
};
use ua_store::metrics_store::{
    BaseFilterSpec, CustomAgg, CustomMeasureSpec, CustomMetricSpec, MetricDefinitionRow, NamedExpr,
    ProposeDraftInput, SimpleMeasureSpec, propose_draft, publish_draft, retire_published,
};

use super::events::EventReader;
use crate::registry::{Registry, ToolCtx, tool};

/// Default `semantic_model` name for custom org-governed metrics when omitted.
const DEFAULT_CUSTOM_MODEL: &str = "org_metrics";
/// Maximum byte length of imported Ossie YAML/JSON or OKF Markdown payload.
const MAX_IMPORT_BYTES: usize = 65_536;
/// Maximum number of metric definitions created in a single `metric_import` call.
const MAX_METRICS_PER_IMPORT: usize = 32;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricListArgs {
    /// Optional dataset filter (`tasks`, `tool_calls`, `delegations`, `approvals`, `cost_events`).
    #[serde(default)]
    dataset: Option<String>,
    /// Output format: `"summary"` (default), `"ossie_yaml"`, or `"ossie_json"`.
    #[serde(default)]
    format: Option<String>,
    /// Include unpublished `draft` organization metric definitions (default `false`).
    #[serde(default)]
    include_drafts: bool,
    /// Include `superseded` and `retired` organization metric definitions (default `false`).
    #[serde(default)]
    include_retired: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricFilterArg {
    /// Dimension name; must appear in the metric's `dimensions` allow-list.
    dimension: String,
    /// Operator: `"eq"`, `"in"`, `"gte"`, `"lt"`, or `"is_null"`.
    op: String,
    /// Predicate operand (scalar for `eq`/`gte`/`lt`, array for `in`, optional bool for `is_null`).
    #[serde(default)]
    operand: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricQueryArgs {
    /// Registered metric name (see `metric_list`).
    metric: String,
    /// Optional `"sha256:<hex>"` semantic model version pin; mismatched versions fail closed with `metric_version_mismatch` (built-ins) or `metric_version_not_found` (org definitions).
    #[serde(default)]
    semantic_model_version: Option<String>,
    /// Optional grouping dimensions; every entry must be in the metric's allow-list (`dimension_not_allowed`).
    #[serde(default)]
    dimensions: Option<Vec<String>>,
    /// Optional UTC time bucket grain (`"hour"`, `"day"`, `"week"` (Monday ISO), or `"month"`).
    #[serde(default)]
    time_grain: Option<String>,
    /// Optional structured filter predicates on allow-listed dimensions.
    #[serde(default)]
    filters: Option<Vec<MetricFilterArg>>,
    /// Optional RFC 3339 UTC lower bound on the metric's `default_time_dimension`.
    #[serde(default)]
    since: Option<String>,
    /// Optional RFC 3339 UTC upper bound (defaults to the hub clock `now()`).
    #[serde(default)]
    as_of: Option<String>,
    /// When `true`, compiles SQL and returns the plan without executing against SQLite.
    #[serde(default)]
    explain: bool,
    /// Group row limit (`1..=1000`, default `100`). Ignored for ungrouped scalar metrics.
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BaseFilterArg {
    /// Catalog column name on the metric's dataset.
    column: String,
    /// Operator: `"eq"`, `"in"`, `"gte"`, `"lt"`, or `"is_null"`.
    op: String,
    /// Bound SQLite predicate operand (never raw SQL).
    #[serde(default)]
    operand: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SimpleMeasureArg {
    /// Aggregation function: `"count"`, `"count_distinct"`, `"sum"`, `"avg"`, `"min"`, or `"max"`.
    agg: String,
    /// Optional catalog column name (required for `count_distinct`, `min`, `max`, and numeric `sum`/`avg` without `expr`).
    #[serde(default)]
    column: Option<String>,
    /// Optional closed named transform (`"nonneg_days_between(created_at, completed_at)"` or `"effective_api_cost_microusd"`).
    #[serde(default)]
    expr: Option<String>,
    /// Optional single structured predicate applied via `CASE WHEN` inside the aggregation.
    #[serde(default)]
    filter: Option<BaseFilterArg>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
enum MeasureArg {
    /// Ratio metric (`numerator / NULLIF(denominator, 0)` over the same fenced relation).
    Ratio { numerator: SimpleMeasureArg, denominator: SimpleMeasureArg },
    /// Simple single-aggregation metric.
    Simple(SimpleMeasureArg),
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricProposeArgs {
    /// Lowercase ASCII identifier (2..=64 chars, must not shadow a built-in metric).
    name: String,
    /// Organization semantic model name (default `"org_metrics"`, must not be `"ua_hub_operations"` or `"ua_hub_cost"`).
    #[serde(default)]
    semantic_model: Option<String>,
    /// Human-readable description (up to 2000 bytes).
    #[serde(default)]
    description: String,
    /// Owning team or person label (defaults to the proposing caller's label).
    #[serde(default)]
    owner: Option<String>,
    /// Closed hub dataset name (`tasks`, `tool_calls`, `delegations`, `approvals`, or `cost_events`).
    dataset: String,
    /// Structured measure AST (simple aggregation or ratio of two simple aggregations; never raw SQL).
    measure: MeasureArg,
    /// Allow-listed dimension columns on `dataset` (must include `default_time_dimension`).
    dimensions: Vec<String>,
    /// Default RFC 3339 timestamp column on `dataset` used for `since`/`as_of` and `time_grain`.
    default_time_dimension: String,
    /// Allowed UTC time grains (`hour`, `day`, `week`, `month`; defaults to all four).
    #[serde(default)]
    allowed_grains: Option<Vec<String>>,
    /// Optional structured base predicates applied before aggregation.
    #[serde(default)]
    base_filters: Option<Vec<BaseFilterArg>>,
    /// Days after publication before the definition is flagged stale (1..=3650, default 90).
    #[serde(default)]
    stale_after_days: Option<u32>,
    /// Optional explicit RFC 3339 UTC staleness deadline.
    #[serde(default)]
    stale_after: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricImportArgs {
    /// Import payload format: `"ossie_yaml"`, `"ossie_json"`, or `"okf_markdown"`.
    format: String,
    /// Raw Ossie `0.1.1` YAML/JSON document or OKF v0.3 stage-2 Markdown note with YAML frontmatter (max 64 KiB).
    content: String,
    /// Optional override for the target `semantic_model` name (must not be a reserved built-in model).
    #[serde(default)]
    semantic_model: Option<String>,
    /// Optional override for the metric `owner` field.
    #[serde(default)]
    owner: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricPublishArgs {
    /// ULID of the `draft` metric definition to publish.
    id: String,
    /// Optional explicit RFC 3339 UTC staleness deadline override (defaults to draft's `stale_after` or `published_at + stale_after_days`).
    #[serde(default)]
    stale_after: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricRetireArgs {
    /// ULID of the `published` metric definition to retire.
    id: String,
}

fn parse_list_format(raw: Option<&str>) -> UaResult<ListFormat> {
    match raw {
        None | Some("summary") => Ok(ListFormat::Summary),
        Some("ossie_yaml") => Ok(ListFormat::OssieYaml),
        Some("ossie_json") => Ok(ListFormat::OssieJson),
        Some(other) => Err(UaError::invalid(format!(
            "unknown format '{other}'; expected one of: summary, ossie_yaml, ossie_json"
        ))),
    }
}

fn parse_time_grain(raw: &str) -> UaResult<TimeGrain> {
    match raw {
        "hour" => Ok(TimeGrain::Hour),
        "day" => Ok(TimeGrain::Day),
        "week" => Ok(TimeGrain::Week),
        "month" => Ok(TimeGrain::Month),
        other => Err(UaError::invalid(format!(
            "unknown time_grain '{other}'; expected one of: hour, day, week, month"
        ))),
    }
}

fn parse_filter_op(raw: &str) -> UaResult<FilterOp> {
    match raw {
        "eq" => Ok(FilterOp::Eq),
        "in" => Ok(FilterOp::In),
        "gte" => Ok(FilterOp::Gte),
        "lt" => Ok(FilterOp::Lt),
        "is_null" => Ok(FilterOp::IsNull),
        other => Err(UaError::invalid(format!(
            "unknown filter op '{other}'; expected one of: eq, in, gte, lt, is_null"
        ))),
    }
}

fn parse_custom_agg(raw: &str) -> UaResult<CustomAgg> {
    match raw {
        "count" => Ok(CustomAgg::Count),
        "count_distinct" => Ok(CustomAgg::CountDistinct),
        "sum" => Ok(CustomAgg::Sum),
        "avg" => Ok(CustomAgg::Avg),
        "min" => Ok(CustomAgg::Min),
        "max" => Ok(CustomAgg::Max),
        other => Err(UaError::invalid(format!(
            "unknown agg '{other}'; expected one of: count, count_distinct, sum, avg, min, max"
        ))),
    }
}

fn parse_named_expr(raw: &str) -> UaResult<NamedExpr> {
    match raw {
        "nonneg_days_between(created_at, completed_at)" => Ok(NamedExpr::NonnegDaysBetweenCreatedCompleted),
        "effective_api_cost_microusd" => Ok(NamedExpr::EffectiveApiCostMicrousd),
        other => Err(UaError::invalid_code(
            "raw_sql_not_allowed",
            format!(
                "unsupported expression '{other}'; only closed catalog transforms are permitted \
                 (nonneg_days_between(created_at, completed_at), effective_api_cost_microusd)"
            ),
        )),
    }
}

fn convert_base_filter(arg: BaseFilterArg) -> UaResult<BaseFilterSpec> {
    Ok(BaseFilterSpec { column: arg.column, op: parse_filter_op(&arg.op)?, operand: arg.operand })
}

fn convert_simple_measure(arg: SimpleMeasureArg) -> UaResult<SimpleMeasureSpec> {
    Ok(SimpleMeasureSpec {
        agg: parse_custom_agg(&arg.agg)?,
        column: arg.column,
        expr: arg.expr.as_deref().map(parse_named_expr).transpose()?,
        filter: arg.filter.map(convert_base_filter).transpose()?,
    })
}

fn convert_measure(arg: MeasureArg) -> UaResult<CustomMeasureSpec> {
    match arg {
        MeasureArg::Simple(s) => Ok(CustomMeasureSpec::Simple(convert_simple_measure(s)?)),
        MeasureArg::Ratio { numerator, denominator } => Ok(CustomMeasureSpec::Ratio {
            numerator: convert_simple_measure(numerator)?,
            denominator: convert_simple_measure(denominator)?,
        }),
    }
}

/// Caller's `(principal_kind, principal_id)` matching `families/cost.rs::own_principal`.
pub(crate) fn cost_own_principal(caller: &Caller) -> (String, String) {
    match caller.principal() {
        Some((kind, id)) => (kind.as_str().to_string(), id.to_string()),
        None => {
            (if ua_org::authz::person(caller) { "user" } else { "agent" }.to_string(), caller.label.clone())
        }
    }
}

/// Build a full [`MetricScope`] inside an existing SQLite connection/transaction
/// (TOCTOU-free for Path B `WriteTx` and read snapshots), carrying both
/// `EventReader` `CALL_SCOPE` and `cost_events` operator / own-principal visibility.
pub(crate) fn metric_scope_on_conn(
    conn: &rusqlite::Connection,
    cfg: &ua_core::Config,
    caller: &Caller,
) -> UaResult<MetricScope> {
    let mut scope = EventReader::new(cfg, caller).metric_scope();
    scope.cost_operator = ua_org::authz::holds_org_operator(conn, cfg, caller, &caller.org_id)?;
    scope.own_principal = Some(cost_own_principal(caller));
    Ok(scope)
}

/// Build a full [`MetricScope`] carrying both `EventReader` `CALL_SCOPE` and
/// `cost_events` operator / own-principal visibility.
fn metric_scope_for_ctx(ctx: &ToolCtx) -> UaResult<MetricScope> {
    let mut scope = EventReader::new(ctx.hub.cfg(), &ctx.caller).metric_scope();
    scope.cost_operator = ctx.org_operator(&ctx.caller.org_id)?;
    scope.own_principal = Some(cost_own_principal(&ctx.caller));
    Ok(scope)
}

/// `(actor_label, principal_kind, principal_id_opt)` recorded on draft rows.
fn proposer_identity(caller: &Caller) -> (String, &'static str, Option<String>) {
    match caller.principal() {
        Some((kind, id)) => (caller.label.clone(), kind.as_str(), Some(id.to_string())),
        None => (caller.label.clone(), if ua_org::authz::person(caller) { "user" } else { "agent" }, None),
    }
}

/// `(actor_label, principal_kind, principal_id)` recorded on published rows
/// after `require_org_operator(..., OrgRole::OrgAdmin, &org)` has verified the
/// caller is an authorized human operator/admin.
fn publisher_identity(caller: &Caller) -> (String, &'static str, String) {
    match caller.principal() {
        Some((kind, id)) => (caller.label.clone(), kind.as_str(), id.to_string()),
        None => (caller.label.clone(), "user", caller.label.clone()),
    }
}

fn definition_row_json(row: &MetricDefinitionRow) -> Value {
    let def_val: Value = serde_json::from_str(&row.definition_json).unwrap_or(Value::Null);
    json!({
        "id": row.id,
        "org_id": row.org_id,
        "semantic_model": row.semantic_model,
        "name": row.name,
        "version_num": row.version_num,
        "semantic_model_version": row.semantic_model_version,
        "computation_sha256": row.computation_sha256,
        "dataset": row.dataset,
        "metric_type": row.metric_type,
        "definition": def_val,
        "description": row.description,
        "owner": row.owner,
        "lifecycle": row.lifecycle,
        "stale_after_days": row.stale_after_days,
        "stale_after": row.stale_after,
        "previous_version_id": row.previous_version_id,
        "proposed_by": row.proposed_by,
        "proposed_by_kind": row.proposed_by_kind,
        "proposed_by_id": row.proposed_by_id,
        "published_by": row.published_by,
        "published_by_kind": row.published_by_kind,
        "published_by_id": row.published_by_id,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "published_at": row.published_at,
    })
}

async fn handle_metric_list(ctx: ToolCtx, a: MetricListArgs) -> UaResult<Value> {
    let fmt = parse_list_format(a.format.as_deref())?;
    let org_id = ctx.caller.org_id.clone();
    let dataset = a.dataset;
    let include_drafts = a.include_drafts;
    let include_retired = a.include_retired;
    ctx.hub
        .db()
        .read_async(move |conn| {
            list_metrics_for_org(conn, &org_id, dataset.as_deref(), fmt, include_drafts, include_retired)
        })
        .await
}

async fn handle_metric_query(ctx: ToolCtx, a: MetricQueryArgs) -> UaResult<Value> {
    let time_grain = a.time_grain.as_deref().map(parse_time_grain).transpose()?;
    let mut filters = Vec::new();
    for f in a.filters.unwrap_or_default() {
        filters.push(MetricFilter {
            dimension: f.dimension,
            op: parse_filter_op(&f.op)?,
            operand: f.operand,
        });
    }
    let req = MetricQueryRequest {
        metric: a.metric,
        semantic_model_version: a.semantic_model_version,
        dimensions: a.dimensions.unwrap_or_default(),
        time_grain,
        filters,
        since: a.since,
        as_of: a.as_of,
        limit: a.limit,
        watermark: None,
    };
    let scope = metric_scope_for_ctx(&ctx)?;
    let now = ctx.hub.cfg().clock.timestamp();
    if a.explain {
        return ctx.hub.db().read_async(move |conn| explain_metric_for_org(conn, &req, &scope, now)).await;
    }
    ctx.hub.db().read_async(move |conn| execute_metric_for_org(conn, &req, &scope, now)).await
}

async fn handle_metric_propose(ctx: ToolCtx, a: MetricProposeArgs) -> UaResult<Value> {
    let measure = convert_measure(a.measure)?;
    let allowed_grains = match a.allowed_grains {
        Some(raw) => raw.iter().map(|s| parse_time_grain(s)).collect::<UaResult<Vec<_>>>()?,
        None => vec![TimeGrain::Hour, TimeGrain::Day, TimeGrain::Week, TimeGrain::Month],
    };
    let mut base_filters = Vec::new();
    for bf in a.base_filters.unwrap_or_default() {
        base_filters.push(convert_base_filter(bf)?);
    }
    let spec = CustomMetricSpec {
        dataset: a.dataset,
        measure,
        dimensions: a.dimensions,
        default_time_dimension: a.default_time_dimension,
        allowed_grains,
        base_filters,
    };
    let semantic_model = a
        .semantic_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CUSTOM_MODEL)
        .to_string();
    let owner =
        a.owner.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&ctx.caller.label).to_string();
    let (proposed_by, proposed_by_kind, proposed_by_id) = proposer_identity(&ctx.caller);
    let org_id = ctx.caller.org_id.clone();
    let now = format_ts(ctx.hub.cfg().clock.timestamp());
    let name = a.name;
    let description = a.description;
    let stale_after_days = a.stale_after_days;
    let stale_after = a.stale_after;

    let row = ctx
        .hub
        .db()
        .write_async(move |tx| {
            propose_draft(
                tx,
                &ProposeDraftInput {
                    org_id: &org_id,
                    semantic_model: &semantic_model,
                    name: &name,
                    description: &description,
                    owner: &owner,
                    stale_after_days,
                    stale_after: stale_after.as_deref(),
                    spec: &spec,
                    proposed_by: &proposed_by,
                    proposed_by_kind,
                    proposed_by_id: proposed_by_id.as_deref(),
                    now: &now,
                },
            )
        })
        .await?;

    Ok(json!({ "definition": definition_row_json(&row) }))
}

// ── Ossie 0.1.1 / OKF stage-2 draft-only import parser ──────────────────────

struct ParsedImportDraft {
    semantic_model: String,
    name: String,
    description: String,
    owner: String,
    stale_after_days: Option<u32>,
    stale_after: Option<String>,
    spec: CustomMetricSpec,
}

fn check_runtime_sqlite(obj: &serde_json::Map<String, Value>) -> UaResult<()> {
    if let Some(rt) = obj.get("runtime").and_then(Value::as_str).map(str::trim)
        && !rt.is_empty()
        && rt != "sqlite"
    {
        return Err(UaError::invalid_code(
            "unsupported_runtime",
            format!(
                "metric_import only accepts runtime 'sqlite'; external runtime '{rt}' cannot be imported into the hub SQLite compiler"
            ),
        ));
    }
    Ok(())
}

fn has_untrusted_trust_claims(obj: &serde_json::Map<String, Value>) -> bool {
    let status_claims = obj.get("status").and_then(Value::as_str).is_some_and(|s| {
        matches!(s.trim().to_ascii_lowercase().as_str(), "stable" | "published" | "verified")
    });
    let lifecycle_claims = obj
        .get("lifecycle")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("published"));
    let verified_claims = obj.get("verified").is_some_and(|v| match v {
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::String(s) => !s.trim().is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => false,
    });
    status_claims || lifecycle_claims || verified_claims
}

fn parse_string_vec(val: Option<&Value>, field: &str) -> UaResult<Vec<String>> {
    let arr = val
        .and_then(Value::as_array)
        .ok_or_else(|| UaError::invalid(format!("imported metric requires array '{field}'")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s =
            item.as_str().ok_or_else(|| UaError::invalid(format!("'{field}' entries must be strings")))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_import_base_filter(val: &Value) -> UaResult<BaseFilterSpec> {
    let obj = val.as_object().ok_or_else(|| UaError::invalid("base filter entry must be an object"))?;
    let column = obj
        .get("column")
        .and_then(Value::as_str)
        .ok_or_else(|| UaError::invalid("base filter requires string 'column'"))?
        .to_string();
    let op_str = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| UaError::invalid("base filter requires string 'op'"))?;
    let op = parse_filter_op(op_str)?;
    let operand = obj.get("operand").cloned();
    Ok(BaseFilterSpec { column, op, operand })
}

fn parse_import_simple_measure(val: &Value) -> UaResult<SimpleMeasureSpec> {
    let obj =
        val.as_object().ok_or_else(|| UaError::invalid("measure must be a structured JSON/YAML object"))?;
    if obj.contains_key("sql") || obj.contains_key("raw_sql") {
        return Err(UaError::invalid_code(
            "raw_sql_not_allowed",
            "imported metric measures cannot contain raw SQL; use structured agg/column/expr/filter",
        ));
    }
    let agg_raw = obj
        .get("agg")
        .and_then(Value::as_str)
        .ok_or_else(|| UaError::invalid("measure requires string 'agg'"))?;
    let agg = parse_custom_agg(agg_raw)?;
    let column = match obj.get("column") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(UaError::invalid("measure 'column' must be a string")),
    };
    let expr = match obj.get("expr") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(parse_named_expr(s)?),
        Some(_) => return Err(UaError::invalid("measure 'expr' must be a string")),
    };
    let filter = match obj.get("filter") {
        Some(f) if !f.is_null() => Some(parse_import_base_filter(f)?),
        _ => None,
    };
    Ok(SimpleMeasureSpec { agg, column, expr, filter })
}

fn parse_import_measure(ext: &serde_json::Map<String, Value>) -> UaResult<CustomMeasureSpec> {
    if ext.contains_key("sql") || ext.contains_key("raw_sql") {
        return Err(UaError::invalid_code(
            "raw_sql_not_allowed",
            "raw SQL metric definitions are refused; provide a structured measure AST",
        ));
    }
    if let Some(mval) = ext.get("measure") {
        let mobj = mval.as_object().ok_or_else(|| {
            UaError::invalid_code(
                "raw_sql_not_allowed",
                "'measure' must be a structured object, never a raw SQL string",
            )
        })?;
        if let (Some(num), Some(den)) = (mobj.get("numerator"), mobj.get("denominator")) {
            return Ok(CustomMeasureSpec::Ratio {
                numerator: parse_import_simple_measure(num)?,
                denominator: parse_import_simple_measure(den)?,
            });
        }
        return Ok(CustomMeasureSpec::Simple(parse_import_simple_measure(mval)?));
    }
    if let (Some(num), Some(den)) = (ext.get("numerator"), ext.get("denominator")) {
        return Ok(CustomMeasureSpec::Ratio {
            numerator: parse_import_simple_measure(num)?,
            denominator: parse_import_simple_measure(den)?,
        });
    }
    Err(UaError::invalid_code(
        "raw_sql_not_allowed",
        "imported metric is missing a structured UA_METRICS measure AST (raw expression.dialects SQL is never executed)",
    ))
}

fn build_draft_from_ast_obj(
    name: String,
    semantic_model: String,
    description: String,
    default_owner: &str,
    ast: &serde_json::Map<String, Value>,
) -> UaResult<ParsedImportDraft> {
    check_runtime_sqlite(ast)?;
    let dataset = ast
        .get("dataset")
        .and_then(Value::as_str)
        .ok_or_else(|| UaError::invalid(format!("imported metric '{name}' requires string 'dataset'")))?
        .to_string();
    let measure = parse_import_measure(ast)?;
    let dimensions = parse_string_vec(ast.get("dimensions"), "dimensions")?;
    let default_time_dimension = ast
        .get("default_time_dimension")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            UaError::invalid(format!("imported metric '{name}' requires 'default_time_dimension'"))
        })?
        .to_string();
    let allowed_grains = match ast.get("allowed_grains") {
        Some(v) => parse_string_vec(Some(v), "allowed_grains")?
            .iter()
            .map(|s| parse_time_grain(s))
            .collect::<UaResult<Vec<_>>>()?,
        None => vec![TimeGrain::Hour, TimeGrain::Day, TimeGrain::Week, TimeGrain::Month],
    };
    let mut base_filters = Vec::new();
    match ast.get("base_filters") {
        None | Some(Value::Null) => {}
        Some(Value::Array(arr)) => {
            for bf in arr {
                base_filters.push(parse_import_base_filter(bf)?);
            }
        }
        Some(_) => {
            return Err(UaError::invalid(format!(
                "imported metric '{name}' field 'base_filters' must be an array"
            )));
        }
    }
    let owner = ast
        .get("owner")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_owner)
        .to_string();
    let stale_after_days = match ast.get("stale_after_days") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|u| u32::try_from(u).ok())
                .filter(|&u| (1..=3650).contains(&u))
                .ok_or_else(|| {
                    UaError::invalid(format!(
                        "imported metric '{name}' field 'stale_after_days' must be an integer in 1..=3650"
                    ))
                })?,
        ),
    };
    let stale_after = match ast.get("stale_after") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(UaError::invalid(format!(
                "imported metric '{name}' field 'stale_after' must be an RFC 3339 timestamp string"
            )));
        }
    };

    Ok(ParsedImportDraft {
        semantic_model,
        name,
        description,
        owner,
        stale_after_days,
        stale_after,
        spec: CustomMetricSpec {
            dataset,
            measure,
            dimensions,
            default_time_dimension,
            allowed_grains,
            base_filters,
        },
    })
}

fn parse_ossie_document(
    doc: &Value,
    model_override: Option<&str>,
    owner_override: Option<&str>,
    caller_label: &str,
) -> UaResult<(Vec<ParsedImportDraft>, bool)> {
    let root =
        doc.as_object().ok_or_else(|| UaError::invalid("Ossie document must be a JSON/YAML mapping"))?;
    check_runtime_sqlite(root)?;
    let mut ignored_trust = has_untrusted_trust_claims(root);
    let models = root
        .get("semantic_model")
        .and_then(Value::as_array)
        .ok_or_else(|| UaError::invalid("Ossie document must contain a 'semantic_model' array"))?;

    let mut drafts = Vec::new();
    for m in models {
        let mobj = m.as_object().ok_or_else(|| UaError::invalid("semantic_model entry must be an object"))?;
        check_runtime_sqlite(mobj)?;
        ignored_trust |= has_untrusted_trust_claims(mobj);
        let model_name = model_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| mobj.get("name").and_then(Value::as_str).map(str::trim))
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CUSTOM_MODEL);
        let metrics = mobj
            .get("metrics")
            .and_then(Value::as_array)
            .ok_or_else(|| UaError::invalid("semantic_model entry requires 'metrics' array"))?;

        for metric in metrics {
            if drafts.len() >= MAX_METRICS_PER_IMPORT {
                return Err(UaError::invalid(format!(
                    "at most {MAX_METRICS_PER_IMPORT} metrics may be imported in one call"
                )));
            }
            let met = metric.as_object().ok_or_else(|| UaError::invalid("metric entry must be an object"))?;
            check_runtime_sqlite(met)?;
            ignored_trust |= has_untrusted_trust_claims(met);
            let name = met
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| UaError::invalid("metric entry requires string 'name'"))?
                .to_string();
            let description = met.get("description").and_then(Value::as_str).unwrap_or("").to_string();

            // Locate structured UA_METRICS custom extension; never parse expression.dialects SQL.
            let ext_val = met
                .get("custom_extensions")
                .and_then(Value::as_array)
                .and_then(|exts| {
                    exts.iter().find_map(|e| {
                        let eobj = e.as_object()?;
                        if eobj.get("vendor_name").and_then(Value::as_str) == Some("UA_METRICS") {
                            eobj.get("data")
                        } else {
                            None
                        }
                    })
                })
                .ok_or_else(|| {
                    UaError::invalid_code(
                        "raw_sql_not_allowed",
                        format!(
                            "metric '{name}' lacks a structured UA_METRICS custom_extensions AST; \
                             raw expression.dialects SQL is never executed"
                        ),
                    )
                })?;

            let ast_val: Value = match ext_val {
                Value::String(s) => serde_json::from_str(s).map_err(|e| {
                    UaError::invalid(format!("invalid UA_METRICS JSON for metric '{name}': {e}"))
                })?,
                Value::Object(_) => ext_val.clone(),
                _ => {
                    return Err(UaError::invalid(format!(
                        "UA_METRICS data for metric '{name}' must be a JSON string or object"
                    )));
                }
            };
            let ast_obj = ast_val.as_object().ok_or_else(|| {
                UaError::invalid(format!("UA_METRICS data for metric '{name}' must decode to an object"))
            })?;
            ignored_trust |= has_untrusted_trust_claims(ast_obj);
            let fallback_owner = owner_override.unwrap_or(caller_label);
            let mut draft =
                build_draft_from_ast_obj(name, model_name.to_string(), description, fallback_owner, ast_obj)?;
            if let Some(ov) = owner_override.map(str::trim).filter(|s| !s.is_empty()) {
                draft.owner = ov.to_string();
            }
            drafts.push(draft);
        }
    }
    if drafts.is_empty() {
        return Err(UaError::invalid("Ossie document contains no metrics to import"));
    }
    Ok((drafts, ignored_trust))
}

fn split_yaml_frontmatter(md: &str) -> UaResult<(&str, &str)> {
    let trimmed = md.trim_start_matches('\u{feff}');
    let rest = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
        .ok_or_else(|| UaError::invalid("okf_markdown content must begin with YAML frontmatter ('---')"))?;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let stripped = line.trim_end_matches(['\r', '\n']);
        if stripped == "---" {
            let fm = &rest[..offset];
            let body = &rest[offset + line.len()..];
            return Ok((fm, body));
        }
        offset += line.len();
    }
    Err(UaError::invalid("okf_markdown YAML frontmatter is missing closing '---'"))
}

fn parse_okf_markdown(
    content: &str,
    model_override: Option<&str>,
    owner_override: Option<&str>,
    caller_label: &str,
) -> UaResult<(Vec<ParsedImportDraft>, bool)> {
    let (fm_text, _body) = split_yaml_frontmatter(content)?;
    let fm_val: Value = serde_saphyr::from_str(fm_text)
        .map_err(|e| UaError::invalid(format!("invalid OKF YAML frontmatter: {e}")))?;
    let fm = fm_val.as_object().ok_or_else(|| UaError::invalid("OKF YAML frontmatter must be a mapping"))?;
    check_runtime_sqlite(fm)?;
    let mut ignored_trust = has_untrusted_trust_claims(fm);

    let name = fm
        .get("metric")
        .or_else(|| fm.get("name"))
        .and_then(Value::as_str)
        .ok_or_else(|| UaError::invalid("OKF frontmatter requires 'metric' (or 'name')"))?
        .to_string();
    let semantic_model = model_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fm.get("semantic_model").and_then(Value::as_str).map(str::trim))
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CUSTOM_MODEL)
        .to_string();
    let description =
        fm.get("description").or_else(|| fm.get("summary")).and_then(Value::as_str).unwrap_or("").to_string();

    // Allow nested `ua_metrics` object or flat stage-2 keys in frontmatter.
    let mut merged = fm.clone();
    if let Some(sub) = fm.get("ua_metrics").and_then(Value::as_object) {
        check_runtime_sqlite(sub)?;
        ignored_trust |= has_untrusted_trust_claims(sub);
        for (k, v) in sub {
            merged.insert(k.clone(), v.clone());
        }
    }
    let fallback_owner = owner_override.unwrap_or(caller_label);
    let mut draft = build_draft_from_ast_obj(name, semantic_model, description, fallback_owner, &merged)?;
    if let Some(ov) = owner_override.map(str::trim).filter(|s| !s.is_empty()) {
        draft.owner = ov.to_string();
    }
    Ok((vec![draft], ignored_trust))
}

async fn handle_metric_import(ctx: ToolCtx, a: MetricImportArgs) -> UaResult<Value> {
    if a.content.len() > MAX_IMPORT_BYTES {
        return Err(UaError::invalid(format!("import content exceeds {MAX_IMPORT_BYTES} bytes")));
    }
    let (drafts, ignored_untrusted_trust_claims) = match a.format.as_str() {
        "ossie_json" => {
            let doc: Value = serde_json::from_str(&a.content)
                .map_err(|e| UaError::invalid(format!("invalid ossie_json: {e}")))?;
            parse_ossie_document(&doc, a.semantic_model.as_deref(), a.owner.as_deref(), &ctx.caller.label)?
        }
        "ossie_yaml" => {
            let doc: Value = serde_saphyr::from_str(&a.content)
                .map_err(|e| UaError::invalid(format!("invalid ossie_yaml: {e}")))?;
            parse_ossie_document(&doc, a.semantic_model.as_deref(), a.owner.as_deref(), &ctx.caller.label)?
        }
        "okf_markdown" => parse_okf_markdown(
            &a.content,
            a.semantic_model.as_deref(),
            a.owner.as_deref(),
            &ctx.caller.label,
        )?,
        other => {
            return Err(UaError::invalid(format!(
                "unknown import format '{other}'; expected one of: ossie_yaml, ossie_json, okf_markdown"
            )));
        }
    };

    let (proposed_by, proposed_by_kind, proposed_by_id) = proposer_identity(&ctx.caller);
    let org_id = ctx.caller.org_id.clone();
    let now = format_ts(ctx.hub.cfg().clock.timestamp());

    let inserted = ctx
        .hub
        .db()
        .write_async(move |tx| {
            let mut rows = Vec::with_capacity(drafts.len());
            for d in &drafts {
                let row = propose_draft(
                    tx,
                    &ProposeDraftInput {
                        org_id: &org_id,
                        semantic_model: &d.semantic_model,
                        name: &d.name,
                        description: &d.description,
                        owner: &d.owner,
                        stale_after_days: d.stale_after_days,
                        stale_after: d.stale_after.as_deref(),
                        spec: &d.spec,
                        proposed_by: &proposed_by,
                        proposed_by_kind,
                        proposed_by_id: proposed_by_id.as_deref(),
                        now: &now,
                    },
                )?;
                rows.push(row);
            }
            Ok(rows)
        })
        .await?;

    let defs: Vec<Value> = inserted.iter().map(definition_row_json).collect();
    Ok(json!({
        "imported_count": defs.len(),
        "lifecycle": "draft",
        "ignored_untrusted_trust_claims": ignored_untrusted_trust_claims,
        "definitions": defs,
    }))
}

async fn handle_metric_publish(ctx: ToolCtx, a: MetricPublishArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let (published_by, published_by_kind, published_by_id) = publisher_identity(&ctx.caller);
    let now = format_ts(ctx.hub.cfg().clock.timestamp());
    let ctx2 = ctx.clone();

    let row = ctx
        .hub
        .db()
        .write_async(move |tx| {
            // Re-verify inside the write transaction (`docs/attested-computations.md` §7.3):
            // verified human OrgAdmin / OrgOwner, or hub Operator in default.
            ua_org::authz::require_org_operator(
                tx,
                ctx2.hub.cfg(),
                &ctx2.caller,
                OrgRole::OrgAdmin,
                &org_id,
            )?;
            publish_draft(
                tx,
                &org_id,
                &a.id,
                a.stale_after.as_deref(),
                &published_by,
                published_by_kind,
                &published_by_id,
                &now,
            )
        })
        .await?;

    Ok(json!({ "definition": definition_row_json(&row) }))
}

async fn handle_metric_retire(ctx: ToolCtx, a: MetricRetireArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let (retired_by, retired_by_kind, retired_by_id) = publisher_identity(&ctx.caller);
    let now = format_ts(ctx.hub.cfg().clock.timestamp());
    let ctx2 = ctx.clone();

    let row = ctx
        .hub
        .db()
        .write_async(move |tx| {
            ua_org::authz::require_org_operator(
                tx,
                ctx2.hub.cfg(),
                &ctx2.caller,
                OrgRole::OrgAdmin,
                &org_id,
            )?;
            retire_published(tx, &org_id, &a.id, &retired_by, retired_by_kind, &retired_by_id, &now)
        })
        .await?;

    Ok(json!({ "definition": definition_row_json(&row) }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "metric_list",
            "List built-in and organization-governed declarative hub metrics (summary or Apache Ossie 0.1.1 YAML/JSON export).",
            handle_metric_list,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "metric_query",
            "Compile and optionally execute one registered declarative metric (built-in or published org definition) with tenant/reader visibility fences and as_of determinism.",
            handle_metric_query,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "metric_propose",
            "Propose a new draft organization-governed declarative metric definition validated against the closed hub dataset catalog (never raw SQL).",
            handle_metric_propose,
        )
        .family("observability"),
    );
    r.add(
        tool(
            "metric_import",
            "Import an Apache Ossie 0.1.1 YAML/JSON or OKF stage-2 Markdown metric definition strictly as a draft (ignoring untrusted status/verified claims and refusing external runtimes or raw SQL).",
            handle_metric_import,
        )
        .family("observability"),
    );
    r.add(
        tool(
            "metric_publish",
            "Publish a draft organization-governed metric definition (verified human OrgAdmin / OrgOwner or default-org Operator only), superseding any prior published version and emitting agent.computation.definition_published.",
            handle_metric_publish,
        )
        .family("observability"),
    );
    r.add(
        tool(
            "metric_retire",
            "Retire a published organization-governed metric definition (verified human OrgAdmin / OrgOwner or default-org Operator only) while keeping historical versions immutable and explainable by semantic_model_version.",
            handle_metric_retire,
        )
        .family("observability"),
    );
}
