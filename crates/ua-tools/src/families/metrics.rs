//! Declarative metric tools (`docs/metrics.md` §6, task `#3123` Slice 1):
//! `metric_list` and `metric_query`.
//!
//! Both tools are read-only, run through `Registry::call`, project caller
//! visibility through [`super::events::EventReader`], and delegate all SQL
//! compilation and execution to `ua_store::metrics`.

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use ua_core::{UaError, UaResult};
use ua_store::metrics::{
    FilterOp, ListFormat, MetricFilter, MetricQueryRequest, TimeGrain, execute_metric, explain_metric,
    list_metrics,
};

use super::events::EventReader;
use crate::registry::{Registry, ToolCtx, tool};

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MetricListArgs {
    /// Optional dataset filter (`tasks`, `tool_calls`, `delegations`, `approvals`).
    #[serde(default)]
    dataset: Option<String>,
    /// Output format: `"summary"` (default), `"ossie_yaml"`, or `"ossie_json"`.
    #[serde(default)]
    format: Option<String>,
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
    /// Optional `"sha256:<hex>"` semantic model version pin; mismatched versions fail closed with `metric_version_mismatch`.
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

async fn handle_metric_list(_ctx: ToolCtx, a: MetricListArgs) -> UaResult<Value> {
    let fmt = parse_list_format(a.format.as_deref())?;
    list_metrics(a.dataset.as_deref(), fmt)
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
    let scope = EventReader::new(ctx.hub.cfg(), &ctx.caller).metric_scope();
    let now = ctx.hub.cfg().clock.timestamp();
    if a.explain {
        return explain_metric(&req, &scope, now);
    }
    ctx.hub.db().read_async(move |conn| execute_metric(conn, &req, &scope, now)).await
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "metric_list",
            "List published declarative hub metrics (summary or Apache Ossie 0.1.1 YAML/JSON export).",
            handle_metric_list,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "metric_query",
            "Compile and optionally execute one registered declarative metric with tenant/reader visibility fences and as_of determinism.",
            handle_metric_query,
        )
        .family("observability")
        .read_only(),
    );
}
