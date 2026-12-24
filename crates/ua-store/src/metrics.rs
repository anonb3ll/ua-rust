//! Declarative metric definitions, deterministic SQLite compiler, and scoped
//! query execution (`docs/metrics.md`, task `#3123` Slice 1).
//!
//! All metric SQL compilation and execution lives inside `ua-store` behind
//! closed Rust enums (`DatasetId`, `ColumnId`, `FilterOp`, `TimeGrain`,
//! `MetricId`). Neither definitions nor callers can supply raw SQL fragments;
//! organization, dataset (`tool_calls.page = 0`), and restricted-reader
//! (`CALL_SCOPE`) visibility fences are injected unconditionally into the
//! compiled `WHERE` clause before aggregation.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use jiff::Timestamp;
use rusqlite::Connection;
use rusqlite::types::{Value as SqlValue, ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{UaError, UaResult};

use crate::metrics_store::{
    CustomAgg, MetricDefinitionRow, NamedExpr, ValidatedCustomSpec, ValidatedFilter, ValidatedMeasure,
    ValidatedSimpleMeasure, list_org_definitions, resolve_org_definition,
};

/// Semantic model name for the built-in hub operational metrics.
pub const SEMANTIC_MODEL: &str = "ua_hub_operations";
/// Semantic model name for the built-in hub cost metrics (separate from
/// `ua_hub_operations` so adding cost metrics never mutates the pinned
/// `semantic_model_version` hash of existing `#3158` receipts).
pub const COST_SEMANTIC_MODEL: &str = "ua_hub_cost";
/// Apache Ossie interchange version (`docs/metrics.md` §4).
pub const OSSIE_VERSION: &str = "0.1.1";
/// Apache Ossie adapter tag matching `kg_export`.
pub const OSSIE_ADAPTER: &str = "ossie/0.1.1";
/// Default stale-after horizon advertised on built-in metric definitions.
pub const DEFAULT_STALE_AFTER_DAYS: u32 = 90;
/// Maximum number of operands in an `in` filter list.
const MAX_IN_OPERANDS: usize = 100;
/// Maximum number of caller filters in one query.
const MAX_FILTERS: usize = 32;

/// Output format for `metric_list`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListFormat {
    #[default]
    Summary,
    OssieYaml,
    OssieJson,
}

/// Supported UTC time bucketing grains (`docs/metrics.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeGrain {
    Hour,
    Day,
    Week,
    Month,
}

impl TimeGrain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

fn col_sql_lit(col: ColumnId) -> &'static str {
    match col {
        ColumnId::Id => "id",
        ColumnId::OrgId => "org_id",
        ColumnId::Status => "status",
        ColumnId::Priority => "priority",
        ColumnId::Project => "project",
        ColumnId::Domain => "domain",
        ColumnId::Lane => "lane",
        ColumnId::CreatedAt => "created_at",
        ColumnId::UpdatedAt => "updated_at",
        ColumnId::CompletedAt => "completed_at",
        ColumnId::Tool => "tool",
        ColumnId::Caller => "caller",
        ColumnId::Profile => "profile",
        ColumnId::Transport => "transport",
        ColumnId::StartedAt => "started_at",
        ColumnId::DurationMs => "duration_ms",
        ColumnId::Outcome => "outcome",
        ColumnId::Page => "page",
        ColumnId::FromAgent => "from_agent",
        ColumnId::ToAgent => "to_agent",
        ColumnId::RequestedBy => "requested_by",
        ColumnId::ResolvedAt => "resolved_at",
        ColumnId::PrincipalKind => "principal_kind",
        ColumnId::PrincipalId => "principal_id",
        ColumnId::AgentLabel => "agent_label",
        ColumnId::RunId => "run_id",
        ColumnId::TaskId => "task_id",
        ColumnId::Source => "source",
        ColumnId::Billing => "billing",
        ColumnId::Provider => "provider",
        ColumnId::Model => "model",
        ColumnId::InputTokens => "input_tokens",
        ColumnId::OutputTokens => "output_tokens",
        ColumnId::CacheReadTokens => "cache_read_tokens",
        ColumnId::CacheWriteTokens => "cache_write_tokens",
        ColumnId::ReasoningTokens => "reasoning_tokens",
        ColumnId::CostMicrousd => "cost_microusd",
        ColumnId::RecordedAt => "recorded_at",
    }
}

fn table_sql_lit(ds: DatasetId) -> &'static str {
    match ds {
        DatasetId::Tasks => "tasks",
        DatasetId::ToolCalls => "tool_calls",
        DatasetId::Delegations => "delegations",
        DatasetId::Approvals => "approvals",
        DatasetId::CostEvents => "cost_events",
    }
}

fn grain_bucket_expr(grain: TimeGrain, col: ColumnId) -> String {
    let col_lit = col_sql_lit(col);
    match grain {
        TimeGrain::Hour => format!("strftime('%Y-%m-%dT%H:00:00Z', {col_lit})"),
        TimeGrain::Day => format!("strftime('%Y-%m-%d', {col_lit})"),
        // Monday ISO week start in UTC over canonical RFC 3339 UTC strings.
        TimeGrain::Week => format!("date({col_lit}, 'weekday 0', '-6 days')"),
        TimeGrain::Month => format!("strftime('%Y-%m', {col_lit})"),
    }
}

fn sql_in_placeholders(count: usize) -> String {
    let mut s = String::new();
    for i in 0..count {
        if i > 0 {
            s.push_str(", ");
        }
        s.push('?');
    }
    s
}

/// Supported structured filter operators (`docs/metrics.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Eq,
    In,
    Gte,
    Lt,
    IsNull,
}

impl FilterOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::In => "in",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::IsNull => "is_null",
        }
    }
}

/// One caller-supplied structured filter predicate.
///
/// Uses `operand` rather than `value` so `approval_contract.rs`'s secret-name
/// scanner stays strict without special-casing read-only filter predicates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricFilter {
    pub dimension: String,
    pub op: FilterOp,
    #[serde(default)]
    pub operand: Option<Value>,
}

/// Pure-data reader scope projected from `EventReader` in `ua-tools`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricScope {
    pub org_id: String,
    /// True when the reader counts every caller's `tool_calls` within `org_id`.
    pub unrestricted: bool,
    /// Verified caller label used when `!unrestricted` (`CALL_SCOPE`).
    pub own_caller: Option<String>,
    /// True when the reader holds organization operator authority over
    /// `cost_events` (`ua_org::authz::holds_org_operator`, matching `cost_rollup`).
    pub cost_operator: bool,
    /// Caller's `(principal_kind, principal_id)` for `cost_events` visibility
    /// when `!cost_operator`.
    pub own_principal: Option<(String, String)>,
}

impl MetricScope {
    pub fn scope_mode(&self, dataset: DatasetId) -> &'static str {
        match dataset {
            DatasetId::ToolCalls => {
                if self.unrestricted {
                    "all"
                } else {
                    "own_calls"
                }
            }
            DatasetId::CostEvents => {
                if self.cost_operator {
                    "all"
                } else {
                    "own_principal"
                }
            }
            DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => "org_only",
        }
    }
}

/// Optional monotonic integer watermark for append-only replay (`#3158` hook).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricWatermark {
    pub table: String,
    pub max_id: i64,
}

/// Typed query request accepted by `explain_metric` and `execute_metric`.
#[derive(Debug, Clone, Default)]
pub struct MetricQueryRequest {
    pub metric: String,
    pub semantic_model_version: Option<String>,
    pub dimensions: Vec<String>,
    pub time_grain: Option<TimeGrain>,
    pub filters: Vec<MetricFilter>,
    pub since: Option<String>,
    pub as_of: Option<String>,
    pub limit: Option<usize>,
    pub watermark: Option<MetricWatermark>,
}

/// Metadata summary returned by `resolve_metric` (also consumed by `#3158`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSummary {
    pub name: &'static str,
    pub metric_type: &'static str,
    pub dataset: DatasetId,
    pub description: &'static str,
    pub owner: &'static str,
    pub semantic_model: &'static str,
    pub semantic_model_version: String,
    pub computation_sha256: String,
    pub dimensions: Vec<&'static str>,
    pub default_time_dimension: &'static str,
    pub allowed_grains: Vec<TimeGrain>,
    pub point_in_time: &'static str,
    pub stale_after_days: u32,
    pub lifecycle: &'static str,
}

/// Owned metadata summary returned by [`resolve_metric_for_org`] for both
/// built-in and org-governed custom metric definitions (`#3158` Slice 3a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMetricSummary {
    pub name: String,
    pub metric_type: String,
    pub dataset: DatasetId,
    pub description: String,
    pub owner: String,
    pub semantic_model: String,
    pub semantic_model_version: String,
    pub computation_sha256: String,
    pub dimensions: Vec<String>,
    pub default_time_dimension: String,
    pub allowed_grains: Vec<TimeGrain>,
    pub point_in_time: &'static str,
    pub stale_after_days: u32,
    pub stale_after: Option<String>,
    pub published_at: Option<String>,
    pub lifecycle: String,
}

impl From<MetricSummary> for ResolvedMetricSummary {
    fn from(s: MetricSummary) -> Self {
        Self {
            name: s.name.to_string(),
            metric_type: s.metric_type.to_string(),
            dataset: s.dataset,
            description: s.description.to_string(),
            owner: s.owner.to_string(),
            semantic_model: s.semantic_model.to_string(),
            semantic_model_version: s.semantic_model_version,
            computation_sha256: s.computation_sha256,
            dimensions: s.dimensions.into_iter().map(str::to_string).collect(),
            default_time_dimension: s.default_time_dimension.to_string(),
            allowed_grains: s.allowed_grains,
            point_in_time: s.point_in_time,
            stale_after_days: s.stale_after_days,
            stale_after: None,
            published_at: None,
            lifecycle: s.lifecycle.to_string(),
        }
    }
}

/// Closed catalog of hub SQLite tables supported by governed metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatasetId {
    Tasks,
    ToolCalls,
    Delegations,
    Approvals,
    CostEvents,
}

impl DatasetId {
    /// Core operational datasets included in `ua_hub_operations` (unchanged
    /// so `ua_hub_operations`'s `semantic_model_version` stays stable).
    pub const OPERATIONS_ALL: [Self; 4] = [Self::Tasks, Self::ToolCalls, Self::Delegations, Self::Approvals];

    pub const ALL: [Self; 5] =
        [Self::Tasks, Self::ToolCalls, Self::Delegations, Self::Approvals, Self::CostEvents];

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tasks" => Some(Self::Tasks),
            "tool_calls" => Some(Self::ToolCalls),
            "delegations" => Some(Self::Delegations),
            "approvals" => Some(Self::Approvals),
            "cost_events" => Some(Self::CostEvents),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tasks => "tasks",
            Self::ToolCalls => "tool_calls",
            Self::Delegations => "delegations",
            Self::Approvals => "approvals",
            Self::CostEvents => "cost_events",
        }
    }

    pub const fn sql_table(self) -> &'static str {
        self.as_str()
    }

    pub const fn source_name(self) -> &'static str {
        match self {
            Self::Tasks => "ua_hub.tasks",
            Self::ToolCalls => "ua_hub.tool_calls",
            Self::Delegations => "ua_hub.delegations",
            Self::Approvals => "ua_hub.approvals",
            Self::CostEvents => "ua_hub.cost_events",
        }
    }

    pub const fn primary_key(self) -> &'static str {
        "id"
    }

    pub const fn point_in_time(self) -> &'static str {
        match self {
            Self::ToolCalls => "append_only",
            Self::Tasks | Self::Delegations | Self::Approvals | Self::CostEvents => "created_at_snapshot",
        }
    }

    pub const fn default_time_col(self) -> ColumnId {
        match self {
            Self::ToolCalls => ColumnId::StartedAt,
            Self::CostEvents => ColumnId::RecordedAt,
            Self::Tasks | Self::Delegations | Self::Approvals => ColumnId::CreatedAt,
        }
    }

    pub const fn watermark_col(self) -> Option<ColumnId> {
        match self {
            Self::ToolCalls => Some(ColumnId::Id),
            Self::Tasks | Self::Delegations | Self::Approvals | Self::CostEvents => None,
        }
    }

    pub const fn columns(self) -> &'static [ColumnId] {
        match self {
            Self::Tasks => &[
                ColumnId::Id,
                ColumnId::OrgId,
                ColumnId::Status,
                ColumnId::Priority,
                ColumnId::Project,
                ColumnId::Domain,
                ColumnId::Lane,
                ColumnId::CreatedAt,
                ColumnId::UpdatedAt,
                ColumnId::CompletedAt,
            ],
            Self::ToolCalls => &[
                ColumnId::Id,
                ColumnId::OrgId,
                ColumnId::Tool,
                ColumnId::Caller,
                ColumnId::Profile,
                ColumnId::Transport,
                ColumnId::StartedAt,
                ColumnId::DurationMs,
                ColumnId::Outcome,
                ColumnId::Page,
            ],
            Self::Delegations => &[
                ColumnId::Id,
                ColumnId::OrgId,
                ColumnId::FromAgent,
                ColumnId::ToAgent,
                ColumnId::Status,
                ColumnId::CreatedAt,
                ColumnId::CompletedAt,
            ],
            Self::Approvals => &[
                ColumnId::Id,
                ColumnId::OrgId,
                ColumnId::Tool,
                ColumnId::RequestedBy,
                ColumnId::Status,
                ColumnId::CreatedAt,
                ColumnId::ResolvedAt,
            ],
            Self::CostEvents => &[
                ColumnId::Id,
                ColumnId::OrgId,
                ColumnId::PrincipalKind,
                ColumnId::PrincipalId,
                ColumnId::AgentLabel,
                ColumnId::RunId,
                ColumnId::TaskId,
                ColumnId::Source,
                ColumnId::Billing,
                ColumnId::Provider,
                ColumnId::Model,
                ColumnId::InputTokens,
                ColumnId::OutputTokens,
                ColumnId::CacheReadTokens,
                ColumnId::CacheWriteTokens,
                ColumnId::ReasoningTokens,
                ColumnId::CostMicrousd,
                ColumnId::RecordedAt,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColKind {
    Text,
    Int,
    Ts,
}

/// Closed catalog of typed SQLite columns across supported hub datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColumnId {
    Id,
    OrgId,
    Status,
    Priority,
    Project,
    Domain,
    Lane,
    CreatedAt,
    UpdatedAt,
    CompletedAt,
    Tool,
    Caller,
    Profile,
    Transport,
    StartedAt,
    DurationMs,
    Outcome,
    Page,
    FromAgent,
    ToAgent,
    RequestedBy,
    ResolvedAt,
    PrincipalKind,
    PrincipalId,
    AgentLabel,
    RunId,
    TaskId,
    Source,
    Billing,
    Provider,
    Model,
    InputTokens,
    OutputTokens,
    CacheReadTokens,
    CacheWriteTokens,
    ReasoningTokens,
    CostMicrousd,
    RecordedAt,
}

impl ColumnId {
    pub fn parse_for_dataset(ds: DatasetId, name: &str) -> Option<Self> {
        ds.columns().iter().copied().find(|c| c.sql_name() == name)
    }

    pub const fn sql_name(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::OrgId => "org_id",
            Self::Status => "status",
            Self::Priority => "priority",
            Self::Project => "project",
            Self::Domain => "domain",
            Self::Lane => "lane",
            Self::CreatedAt => "created_at",
            Self::UpdatedAt => "updated_at",
            Self::CompletedAt => "completed_at",
            Self::Tool => "tool",
            Self::Caller => "caller",
            Self::Profile => "profile",
            Self::Transport => "transport",
            Self::StartedAt => "started_at",
            Self::DurationMs => "duration_ms",
            Self::Outcome => "outcome",
            Self::Page => "page",
            Self::FromAgent => "from_agent",
            Self::ToAgent => "to_agent",
            Self::RequestedBy => "requested_by",
            Self::ResolvedAt => "resolved_at",
            Self::PrincipalKind => "principal_kind",
            Self::PrincipalId => "principal_id",
            Self::AgentLabel => "agent_label",
            Self::RunId => "run_id",
            Self::TaskId => "task_id",
            Self::Source => "source",
            Self::Billing => "billing",
            Self::Provider => "provider",
            Self::Model => "model",
            Self::InputTokens => "input_tokens",
            Self::OutputTokens => "output_tokens",
            Self::CacheReadTokens => "cache_read_tokens",
            Self::CacheWriteTokens => "cache_write_tokens",
            Self::ReasoningTokens => "reasoning_tokens",
            Self::CostMicrousd => "cost_microusd",
            Self::RecordedAt => "recorded_at",
        }
    }

    const fn kind(self) -> ColKind {
        match self {
            Self::Id
            | Self::DurationMs
            | Self::Page
            | Self::TaskId
            | Self::InputTokens
            | Self::OutputTokens
            | Self::CacheReadTokens
            | Self::CacheWriteTokens
            | Self::ReasoningTokens
            | Self::CostMicrousd => ColKind::Int,
            Self::CreatedAt
            | Self::UpdatedAt
            | Self::CompletedAt
            | Self::StartedAt
            | Self::ResolvedAt
            | Self::RecordedAt => ColKind::Ts,
            Self::OrgId
            | Self::Status
            | Self::Priority
            | Self::Project
            | Self::Domain
            | Self::Lane
            | Self::Tool
            | Self::Caller
            | Self::Profile
            | Self::Transport
            | Self::Outcome
            | Self::FromAgent
            | Self::ToAgent
            | Self::RequestedBy
            | Self::PrincipalKind
            | Self::PrincipalId
            | Self::AgentLabel
            | Self::RunId
            | Self::Source
            | Self::Billing
            | Self::Provider
            | Self::Model => ColKind::Text,
        }
    }

    pub const fn is_int(self) -> bool {
        matches!(self.kind(), ColKind::Int)
    }

    pub const fn is_time(self) -> bool {
        matches!(self.kind(), ColKind::Ts)
    }

    pub const fn is_filterable_in_definition(self) -> bool {
        !matches!(self, Self::OrgId | Self::Page)
    }

    pub const fn is_numeric_aggregatable(self) -> bool {
        matches!(
            self,
            Self::DurationMs
                | Self::InputTokens
                | Self::OutputTokens
                | Self::CacheReadTokens
                | Self::CacheWriteTokens
                | Self::ReasoningTokens
                | Self::CostMicrousd
        )
    }

    pub const fn is_dimension_field(self) -> bool {
        !matches!(
            self,
            Self::Id
                | Self::OrgId
                | Self::Page
                | Self::DurationMs
                | Self::InputTokens
                | Self::OutputTokens
                | Self::CacheReadTokens
                | Self::CacheWriteTokens
                | Self::ReasoningTokens
                | Self::CostMicrousd
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseFilter {
    EqText(ColumnId, &'static str),
    IsNotNull(ColumnId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MeasureAst {
    CountAll,
    /// `AVG(max(0.0, (unixepoch(completed_at) - unixepoch(created_at)) / 86400.0))`
    AvgDoneCycleDays,
    /// `SUM(cost_microusd)` over rows whose run (keyed by `(org_id, principal_kind,
    /// principal_id, run_id)` or standalone row when `run_id IS NULL`) has effective
    /// sticky-`api` billing at or before `as_of` (matching `cost_rollup::priced_microusd`).
    SumEffectiveApiMicrousd,
    /// Ratio where numerator is `SUM(CASE WHEN col != val THEN 1 ELSE 0 END)` and denominator is `COUNT(*)`.
    RatioCaseNeOverCount {
        col: ColumnId,
        not_eq: &'static str,
    },
    /// Ratio where numerator is `SUM(CASE WHEN col = num_val THEN 1 ELSE 0 END)`
    /// and denominator is `SUM(CASE WHEN col IN (den_vals) THEN 1 ELSE 0 END)`.
    RatioCaseEqOverIn {
        col: ColumnId,
        num_eq: &'static str,
        den_in: &'static [&'static str],
    },
}

const EFFECTIVE_API_COST_EXPR_SQL: &str = "COALESCE(SUM(CASE WHEN cost_microusd IS NOT NULL AND \
    ((run_id IS NULL AND billing = 'api') OR \
     (run_id IS NOT NULL AND EXISTS (SELECT 1 FROM cost_events AS r \
      WHERE r.org_id = cost_events.org_id \
        AND r.principal_kind = cost_events.principal_kind \
        AND r.principal_id = cost_events.principal_id \
        AND r.run_id = cost_events.run_id \
        AND r.billing = 'api' \
        AND r.recorded_at <= ?))) \
    THEN cost_microusd ELSE 0 END), 0)";

impl MeasureAst {
    const fn metric_type(self) -> &'static str {
        match self {
            Self::CountAll | Self::AvgDoneCycleDays | Self::SumEffectiveApiMicrousd => "simple",
            Self::RatioCaseNeOverCount { .. } | Self::RatioCaseEqOverIn { .. } => "ratio",
        }
    }

    const fn is_ratio(self) -> bool {
        matches!(self, Self::RatioCaseNeOverCount { .. } | Self::RatioCaseEqOverIn { .. })
    }

    /// Deterministic SQLite expression generated for Ossie `expression.dialects` export.
    fn dialect_sql(self) -> String {
        match self {
            Self::CountAll => "COUNT(*)".into(),
            Self::AvgDoneCycleDays => "AVG(CASE WHEN unixepoch(completed_at) > unixepoch(created_at) \
                 THEN CAST(unixepoch(completed_at) - unixepoch(created_at) AS REAL) / 86400.0 \
                 ELSE 0.0 END)"
                .into(),
            Self::SumEffectiveApiMicrousd => EFFECTIVE_API_COST_EXPR_SQL.into(),
            Self::RatioCaseNeOverCount { col, not_eq } => format!(
                "CAST(COALESCE(SUM(CASE WHEN {} != '{}' THEN 1 ELSE 0 END), 0) AS REAL) / NULLIF(COUNT(*), 0)",
                col.sql_name(),
                not_eq
            ),
            Self::RatioCaseEqOverIn { col, num_eq, den_in } => {
                let in_list = den_in.iter().map(|v| format!("'{v}'")).collect::<Vec<_>>().join(", ");
                format!(
                    "CAST(COALESCE(SUM(CASE WHEN {} = '{}' THEN 1 ELSE 0 END), 0) AS REAL) / \
                     NULLIF(COALESCE(SUM(CASE WHEN {} IN ({in_list}) THEN 1 ELSE 0 END), 0), 0)",
                    col.sql_name(),
                    num_eq,
                    col.sql_name(),
                )
            }
        }
    }

    fn ast_json(self) -> Value {
        match self {
            Self::CountAll => json!({ "agg": "count" }),
            Self::AvgDoneCycleDays => json!({
                "agg": "avg",
                "expr": "nonneg_days_between(created_at, completed_at)"
            }),
            Self::SumEffectiveApiMicrousd => json!({
                "agg": "sum",
                "expr": "effective_api_cost_microusd"
            }),
            Self::RatioCaseNeOverCount { col, not_eq } => json!({
                "numerator": { "agg": "sum", "case_ne": [col.sql_name(), not_eq] },
                "denominator": { "agg": "count" }
            }),
            Self::RatioCaseEqOverIn { col, num_eq, den_in } => json!({
                "numerator": { "agg": "sum", "case_eq": [col.sql_name(), num_eq] },
                "denominator": { "agg": "sum", "case_in": [col.sql_name(), den_in] }
            }),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BuiltinMetric {
    name: &'static str,
    description: &'static str,
    owner: &'static str,
    dataset: DatasetId,
    measure: MeasureAst,
    dimensions: &'static [ColumnId],
    default_time_dimension: ColumnId,
    allowed_grains: &'static [TimeGrain],
    base_filters: &'static [BaseFilter],
    stale_after_days: u32,
}

const ALL_GRAINS: &[TimeGrain] = &[TimeGrain::Hour, TimeGrain::Day, TimeGrain::Week, TimeGrain::Month];
const TERMINAL_DELEGATION_STATUSES: &[&str] = &["completed", "failed", "cancelled"];

const BUILTIN_METRICS: &[BuiltinMetric] = &[
    BuiltinMetric {
        name: "tasks_by_status",
        description: "Count of tasks in the caller's organization, optionally grouped by status and task dimensions.",
        owner: "platform",
        dataset: DatasetId::Tasks,
        measure: MeasureAst::CountAll,
        dimensions: &[
            ColumnId::Status,
            ColumnId::Priority,
            ColumnId::Project,
            ColumnId::Domain,
            ColumnId::Lane,
            ColumnId::CreatedAt,
        ],
        default_time_dimension: ColumnId::CreatedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
    BuiltinMetric {
        name: "done_task_cycle_days",
        description: "Mean non-negative cycle time in days from created_at to completed_at for done tasks.",
        owner: "platform",
        dataset: DatasetId::Tasks,
        measure: MeasureAst::AvgDoneCycleDays,
        dimensions: &[
            ColumnId::Priority,
            ColumnId::Project,
            ColumnId::Domain,
            ColumnId::Lane,
            ColumnId::CreatedAt,
        ],
        default_time_dimension: ColumnId::CreatedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[
            BaseFilter::EqText(ColumnId::Status, "done"),
            BaseFilter::IsNotNull(ColumnId::CompletedAt),
        ],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
    BuiltinMetric {
        name: "tool_call_count",
        description: "Count of non-paginated governed tool calls visible to the caller.",
        owner: "platform",
        dataset: DatasetId::ToolCalls,
        measure: MeasureAst::CountAll,
        dimensions: &[
            ColumnId::Tool,
            ColumnId::Caller,
            ColumnId::Profile,
            ColumnId::Transport,
            ColumnId::Outcome,
            ColumnId::StartedAt,
        ],
        default_time_dimension: ColumnId::StartedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
    BuiltinMetric {
        name: "tool_call_error_rate",
        description: "Fraction of non-paginated governed tool calls visible to the caller whose outcome is not 'ok'.",
        owner: "platform",
        dataset: DatasetId::ToolCalls,
        measure: MeasureAst::RatioCaseNeOverCount { col: ColumnId::Outcome, not_eq: "ok" },
        dimensions: &[
            ColumnId::Tool,
            ColumnId::Caller,
            ColumnId::Profile,
            ColumnId::Transport,
            ColumnId::Outcome,
            ColumnId::StartedAt,
        ],
        default_time_dimension: ColumnId::StartedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
    BuiltinMetric {
        name: "delegation_completion_rate",
        description: "Fraction of terminal delegations (completed, failed, cancelled) that finished completed.",
        owner: "platform",
        dataset: DatasetId::Delegations,
        measure: MeasureAst::RatioCaseEqOverIn {
            col: ColumnId::Status,
            num_eq: "completed",
            den_in: TERMINAL_DELEGATION_STATUSES,
        },
        dimensions: &[ColumnId::FromAgent, ColumnId::ToAgent, ColumnId::Status, ColumnId::CreatedAt],
        default_time_dimension: ColumnId::CreatedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
    BuiltinMetric {
        name: "approval_queue_pending",
        description: "Count of pending human approval requests in the caller's organization.",
        owner: "platform",
        dataset: DatasetId::Approvals,
        measure: MeasureAst::CountAll,
        dimensions: &[ColumnId::Tool, ColumnId::RequestedBy, ColumnId::CreatedAt],
        default_time_dimension: ColumnId::CreatedAt,
        allowed_grains: ALL_GRAINS,
        base_filters: &[BaseFilter::EqText(ColumnId::Status, "pending")],
        stale_after_days: DEFAULT_STALE_AFTER_DAYS,
    },
];

/// Separate built-in semantic model for cost metrics (`ua_hub_cost`) so
/// `ua_hub_operations`'s `semantic_model_version` stays immutable for existing
/// `#3158` receipts.
const COST_BUILTIN_METRICS: &[BuiltinMetric] = &[BuiltinMetric {
    name: "cost_spend_microusd",
    description: "Total priced API spend in micro-USD over cost_events using sticky-API run effective billing (matching cost_rollup::priced_microusd).",
    owner: "platform",
    dataset: DatasetId::CostEvents,
    measure: MeasureAst::SumEffectiveApiMicrousd,
    dimensions: &[
        ColumnId::Provider,
        ColumnId::Model,
        ColumnId::Source,
        ColumnId::Billing,
        ColumnId::TaskId,
        ColumnId::RecordedAt,
    ],
    default_time_dimension: ColumnId::RecordedAt,
    allowed_grains: ALL_GRAINS,
    base_filters: &[],
    stale_after_days: DEFAULT_STALE_AFTER_DAYS,
}];

struct Catalog {
    semantic_model_version: String,
    ossie_document: Value,
    ossie_yaml: String,
    computation_hashes: BTreeMap<&'static str, String>,
}

static CATALOG: LazyLock<Catalog> = LazyLock::new(build_catalog);
static COST_CATALOG: LazyLock<Catalog> = LazyLock::new(build_cost_catalog);

/// Whether `name` is reserved by a built-in metric in `ua_hub_operations` or `ua_hub_cost`.
pub fn is_builtin_metric_name(name: &str) -> bool {
    BUILTIN_METRICS.iter().chain(COST_BUILTIN_METRICS.iter()).any(|m| m.name == name)
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn canonical_sha256(v: &Value) -> String {
    let s = ua_core::canonical::to_string(v);
    sha256_prefixed(s.as_bytes())
}

fn base_filter_json(bf: BaseFilter) -> Value {
    match bf {
        BaseFilter::EqText(col, val) => json!({
            "column": col.sql_name(),
            "op": "eq",
            "operand": val,
        }),
        BaseFilter::IsNotNull(col) => json!({
            "column": col.sql_name(),
            "op": "is_null",
            "operand": false,
        }),
    }
}

fn metric_extension_json(m: &BuiltinMetric) -> Value {
    let mut obj = Map::new();
    obj.insert("metric_type".into(), json!(m.measure.metric_type()));
    obj.insert("dataset".into(), json!(m.dataset.as_str()));
    obj.insert("owner".into(), json!(m.owner));
    obj.insert("dimensions".into(), json!(m.dimensions.iter().map(|c| c.sql_name()).collect::<Vec<_>>()));
    obj.insert("default_time_dimension".into(), json!(m.default_time_dimension.sql_name()));
    obj.insert(
        "allowed_grains".into(),
        json!(m.allowed_grains.iter().map(|g| g.as_str()).collect::<Vec<_>>()),
    );
    obj.insert("measure".into(), m.measure.ast_json());
    if !m.base_filters.is_empty() {
        obj.insert(
            "base_filters".into(),
            Value::Array(m.base_filters.iter().copied().map(base_filter_json).collect()),
        );
    }
    obj.insert("point_in_time".into(), json!(m.dataset.point_in_time()));
    obj.insert("stale_after_days".into(), json!(m.stale_after_days));
    Value::Object(obj)
}

fn build_ossie_document_for(
    model_name: &str,
    model_desc: &str,
    datasets_slice: &[DatasetId],
    metrics_slice: &[BuiltinMetric],
    dataset_filter: Option<DatasetId>,
) -> Value {
    let datasets: Vec<Value> = datasets_slice
        .iter()
        .copied()
        .filter(|d| dataset_filter.is_none_or(|f| f == *d))
        .map(|d| {
            let fields: Vec<Value> = d
                .columns()
                .iter()
                .copied()
                .filter(|c| *c != ColumnId::OrgId && *c != ColumnId::Page)
                .map(|c| {
                    let mut field = Map::new();
                    field.insert("name".into(), json!(c.sql_name()));
                    if c.is_dimension_field() {
                        field.insert("dimension".into(), json!({ "is_time": c.is_time() }));
                    }
                    field.insert(
                        "expression".into(),
                        json!({ "dialects": [{ "dialect": "ANSI_SQL", "expression": c.sql_name() }] }),
                    );
                    Value::Object(field)
                })
                .collect();
            json!({
                "name": d.as_str(),
                "source": d.source_name(),
                "primary_key": [d.primary_key()],
                "fields": fields,
            })
        })
        .collect();

    let metrics: Vec<Value> = metrics_slice
        .iter()
        .filter(|m| dataset_filter.is_none_or(|f| f == m.dataset))
        .map(|m| {
            let ext = metric_extension_json(m);
            let ext_str = ua_core::canonical::to_string(&ext);
            json!({
                "name": m.name,
                "description": m.description,
                "expression": {
                    "dialects": [{ "dialect": "SQLITE", "expression": m.measure.dialect_sql() }]
                },
                "custom_extensions": [{
                    "vendor_name": "UA_METRICS",
                    "data": ext_str,
                }],
            })
        })
        .collect();

    json!({
        "version": OSSIE_VERSION,
        "adapter": OSSIE_ADAPTER,
        "semantic_model": [{
            "name": model_name,
            "description": model_desc,
            "datasets": datasets,
            "metrics": metrics,
        }],
    })
}

fn build_ossie_document(dataset_filter: Option<DatasetId>) -> Value {
    build_ossie_document_for(
        SEMANTIC_MODEL,
        "Core governed operational metrics over hub SQLite tables.",
        &DatasetId::OPERATIONS_ALL,
        BUILTIN_METRICS,
        dataset_filter,
    )
}

fn build_cost_ossie_document(dataset_filter: Option<DatasetId>) -> Value {
    build_ossie_document_for(
        COST_SEMANTIC_MODEL,
        "Governed API spend metrics over hub cost_events with sticky-API run effective billing.",
        &[DatasetId::CostEvents],
        COST_BUILTIN_METRICS,
        dataset_filter,
    )
}

fn validate_metric_slice(metrics: &[BuiltinMetric]) {
    let mut seen = BTreeMap::new();
    for m in metrics {
        assert!(seen.insert(m.name, ()).is_none(), "duplicate built-in metric {}", m.name);
        let ds_cols = m.dataset.columns();
        for dim in m.dimensions {
            assert!(
                ds_cols.contains(dim),
                "metric {} declares dimension {:?} absent from dataset {:?}",
                m.name,
                dim,
                m.dataset
            );
        }
        assert!(
            m.default_time_dimension.is_time() && m.dimensions.contains(&m.default_time_dimension),
            "metric {} default_time_dimension must be a time column in dimensions",
            m.name
        );
        for bf in m.base_filters {
            let col = match *bf {
                BaseFilter::EqText(c, _) | BaseFilter::IsNotNull(c) => c,
            };
            assert!(
                ds_cols.contains(&col),
                "metric {} base_filter column {:?} absent from dataset {:?}",
                m.name,
                col,
                m.dataset
            );
        }
    }
}

fn build_catalog() -> Catalog {
    validate_metric_slice(BUILTIN_METRICS);
    let doc = build_ossie_document(None);
    let version = canonical_sha256(&doc);
    let yaml = render_yaml(&doc);
    let mut computation_hashes = BTreeMap::new();
    for m in BUILTIN_METRICS {
        let ast = metric_extension_json(m);
        computation_hashes.insert(m.name, canonical_sha256(&ast));
    }
    Catalog { semantic_model_version: version, ossie_document: doc, ossie_yaml: yaml, computation_hashes }
}

fn build_cost_catalog() -> Catalog {
    validate_metric_slice(COST_BUILTIN_METRICS);
    let doc = build_cost_ossie_document(None);
    let version = canonical_sha256(&doc);
    let yaml = render_yaml(&doc);
    let mut computation_hashes = BTreeMap::new();
    for m in COST_BUILTIN_METRICS {
        let ast = metric_extension_json(m);
        computation_hashes.insert(m.name, canonical_sha256(&ast));
    }
    Catalog { semantic_model_version: version, ossie_document: doc, ossie_yaml: yaml, computation_hashes }
}

/// Canonical `sha256:<hex>` content hash of the published built-in operational semantic model.
pub fn semantic_model_version() -> &'static str {
    &CATALOG.semantic_model_version
}

/// Canonical `sha256:<hex>` content hash of the published built-in cost semantic model (`ua_hub_cost`).
pub fn cost_semantic_model_version() -> &'static str {
    &COST_CATALOG.semantic_model_version
}

struct BuiltinLookup {
    metric: &'static BuiltinMetric,
    model_name: &'static str,
    catalog: &'static Catalog,
}

fn find_builtin_optional(name: &str) -> Option<BuiltinLookup> {
    if let Some(m) = BUILTIN_METRICS.iter().find(|m| m.name == name) {
        return Some(BuiltinLookup { metric: m, model_name: SEMANTIC_MODEL, catalog: &CATALOG });
    }
    if let Some(m) = COST_BUILTIN_METRICS.iter().find(|m| m.name == name) {
        return Some(BuiltinLookup { metric: m, model_name: COST_SEMANTIC_MODEL, catalog: &COST_CATALOG });
    }
    None
}

fn find_metric(name: &str) -> UaResult<BuiltinLookup> {
    find_builtin_optional(name).ok_or_else(|| UaError::not_found(format!("unknown metric '{name}'")))
}

/// Canonical JSON AST of a built-in metric whose SHA-256 equals
/// `strip_sha256_prefix(summary.computation_sha256)` (`#3158` Slice 3a/3b).
pub fn builtin_definition_canonical_json(metric: &str) -> Option<String> {
    let found = find_builtin_optional(metric)?;
    Some(ua_core::canonical::to_string(&metric_extension_json(found.metric)))
}

/// Resolve one built-in OR org-governed metric definition for `org_id` (`#3158` Slice 3a).
/// Built-ins delegate to [`resolve_metric`]; org definitions refuse `draft` rows and
/// allow pinned `superseded`/`retired` revisions when `version` is specified.
pub fn resolve_metric_for_org(
    conn: &Connection,
    org_id: &str,
    metric: &str,
    version: Option<&str>,
) -> UaResult<ResolvedMetricSummary> {
    if find_builtin_optional(metric).is_some() {
        return Ok(resolve_metric(metric, version)?.into());
    }
    let Some(row) = resolve_org_definition(conn, org_id, metric, version)? else {
        return Err(UaError::not_found(format!("unknown metric '{metric}'")));
    };
    let spec = row.validated_spec()?;
    Ok(ResolvedMetricSummary {
        name: row.name,
        metric_type: row.metric_type,
        dataset: spec.dataset,
        description: row.description,
        owner: row.owner,
        semantic_model: row.semantic_model,
        semantic_model_version: row.semantic_model_version,
        computation_sha256: format!("sha256:{}", row.computation_sha256),
        dimensions: spec.dimensions.iter().map(|c| c.sql_name().to_string()).collect(),
        default_time_dimension: spec.default_time_dimension.sql_name().to_string(),
        allowed_grains: spec.allowed_grains,
        point_in_time: spec.dataset.point_in_time(),
        stale_after_days: row.stale_after_days,
        stale_after: row.stale_after,
        published_at: row.published_at,
        lifecycle: row.lifecycle,
    })
}

/// Resolve one built-in metric definition, enforcing OKF stage-1 version pinning
/// (`metric_version_mismatch` when `version` disagrees with the published hash).
pub fn resolve_metric(metric: &str, version: Option<&str>) -> UaResult<MetricSummary> {
    let found = find_metric(metric)?;
    let m = found.metric;
    if let Some(want) = version
        && want != found.catalog.semantic_model_version
    {
        return Err(UaError::invalid_code(
            "metric_version_mismatch",
            format!(
                "requested semantic_model_version '{want}' does not match published '{}'",
                found.catalog.semantic_model_version
            ),
        ));
    }
    Ok(MetricSummary {
        name: m.name,
        metric_type: m.measure.metric_type(),
        dataset: m.dataset,
        description: m.description,
        owner: m.owner,
        semantic_model: found.model_name,
        semantic_model_version: found.catalog.semantic_model_version.clone(),
        computation_sha256: found.catalog.computation_hashes[m.name].clone(),
        dimensions: m.dimensions.iter().map(|c| c.sql_name()).collect(),
        default_time_dimension: m.default_time_dimension.sql_name(),
        allowed_grains: m.allowed_grains.to_vec(),
        point_in_time: m.dataset.point_in_time(),
        stale_after_days: m.stale_after_days,
        lifecycle: "published",
    })
}

/// List published built-in metrics (backward-compatible helper without org DB rows).
pub fn list_metrics(dataset: Option<&str>, format: ListFormat) -> UaResult<Value> {
    list_metrics_impl(None, dataset, format, false, false)
}

/// List built-in metrics (`ua_hub_operations` and `ua_hub_cost`) plus
/// organization-governed `metric_definitions` visible to `org_id`.
pub fn list_metrics_for_org(
    conn: &Connection,
    org_id: &str,
    dataset: Option<&str>,
    format: ListFormat,
    include_drafts: bool,
    include_retired: bool,
) -> UaResult<Value> {
    list_metrics_impl(Some((conn, org_id)), dataset, format, include_drafts, include_retired)
}

fn builtin_summary_json(m: &BuiltinMetric, model: &str, catalog: &Catalog) -> Value {
    json!({
        "name": m.name,
        "metric_type": m.measure.metric_type(),
        "dataset": m.dataset.as_str(),
        "description": m.description,
        "owner": m.owner,
        "version": OSSIE_VERSION,
        "semantic_model": model,
        "semantic_model_version": catalog.semantic_model_version,
        "computation_sha256": catalog.computation_hashes[m.name],
        "dimensions": m.dimensions.iter().map(|c| c.sql_name()).collect::<Vec<_>>(),
        "default_time_dimension": m.default_time_dimension.sql_name(),
        "allowed_grains": m.allowed_grains.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
        "point_in_time": m.dataset.point_in_time(),
        "stale_after": Value::Null,
        "stale_after_days": m.stale_after_days,
        "lifecycle": "published",
    })
}

fn org_def_summary_json(row: &MetricDefinitionRow) -> UaResult<Value> {
    let spec = row.validated_spec()?;
    Ok(json!({
        "id": row.id,
        "name": row.name,
        "version_num": row.version_num,
        "metric_type": row.metric_type,
        "dataset": row.dataset,
        "description": row.description,
        "owner": row.owner,
        "version": OSSIE_VERSION,
        "semantic_model": row.semantic_model,
        "semantic_model_version": row.semantic_model_version,
        "computation_sha256": format!("sha256:{}", row.computation_sha256),
        "dimensions": spec.dimensions.iter().map(|c| c.sql_name()).collect::<Vec<_>>(),
        "default_time_dimension": spec.default_time_dimension.sql_name(),
        "allowed_grains": spec.allowed_grains.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
        "point_in_time": spec.dataset.point_in_time(),
        "stale_after": row.stale_after,
        "stale_after_days": row.stale_after_days,
        "lifecycle": row.lifecycle,
        "published_at": row.published_at,
    }))
}

fn list_metrics_impl(
    org_ctx: Option<(&Connection, &str)>,
    dataset: Option<&str>,
    format: ListFormat,
    include_drafts: bool,
    include_retired: bool,
) -> UaResult<Value> {
    let ds_filter = match dataset {
        Some(raw) => Some(DatasetId::parse(raw).ok_or_else(|| {
            UaError::invalid(format!(
                "unknown dataset '{raw}'; expected one of: tasks, tool_calls, delegations, approvals, cost_events"
            ))
        })?),
        None => None,
    };

    let org_rows = match org_ctx {
        Some((conn, org_id)) => list_org_definitions(
            conn,
            org_id,
            ds_filter.map(DatasetId::as_str),
            include_drafts,
            include_retired,
        )?,
        None => Vec::new(),
    };

    match format {
        ListFormat::Summary => {
            let mut items: Vec<Value> = BUILTIN_METRICS
                .iter()
                .filter(|m| ds_filter.is_none_or(|f| f == m.dataset))
                .map(|m| builtin_summary_json(m, SEMANTIC_MODEL, &CATALOG))
                .chain(
                    COST_BUILTIN_METRICS
                        .iter()
                        .filter(|m| ds_filter.is_none_or(|f| f == m.dataset))
                        .map(|m| builtin_summary_json(m, COST_SEMANTIC_MODEL, &COST_CATALOG)),
                )
                .collect();
            for row in &org_rows {
                items.push(org_def_summary_json(row)?);
            }
            Ok(json!({
                "semantic_model": SEMANTIC_MODEL,
                "semantic_model_version": CATALOG.semantic_model_version,
                "cost_semantic_model": COST_SEMANTIC_MODEL,
                "cost_semantic_model_version": COST_CATALOG.semantic_model_version,
                "metrics": items,
            }))
        }
        ListFormat::OssieJson => {
            let doc = if ds_filter == Some(DatasetId::CostEvents) {
                build_cost_ossie_document(ds_filter)
            } else if ds_filter.is_none() {
                CATALOG.ossie_document.clone()
            } else {
                build_ossie_document(ds_filter)
            };
            Ok(json!({
                "semantic_model": if ds_filter == Some(DatasetId::CostEvents) {
                    COST_SEMANTIC_MODEL
                } else {
                    SEMANTIC_MODEL
                },
                "semantic_model_version": if ds_filter == Some(DatasetId::CostEvents) {
                    &COST_CATALOG.semantic_model_version
                } else {
                    &CATALOG.semantic_model_version
                },
                "format": "ossie_json",
                "document": doc,
            }))
        }
        ListFormat::OssieYaml => {
            let yaml = if ds_filter == Some(DatasetId::CostEvents) {
                COST_CATALOG.ossie_yaml.clone()
            } else if ds_filter.is_none() {
                CATALOG.ossie_yaml.clone()
            } else {
                render_yaml(&build_ossie_document(ds_filter))
            };
            Ok(json!({
                "semantic_model": if ds_filter == Some(DatasetId::CostEvents) {
                    COST_SEMANTIC_MODEL
                } else {
                    SEMANTIC_MODEL
                },
                "semantic_model_version": if ds_filter == Some(DatasetId::CostEvents) {
                    &COST_CATALOG.semantic_model_version
                } else {
                    &CATALOG.semantic_model_version
                },
                "format": "ossie_yaml",
                "yaml": yaml,
            }))
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CompiledFilterShape {
    Eq,
    Gte,
    Lt,
    In(usize),
    IsNull,
    IsNotNull,
}

struct SqlPlan {
    metric: &'static BuiltinMetric,
    model_name: &'static str,
    catalog: &'static Catalog,
    selected_dims: Vec<ColumnId>,
    time_grain: Option<TimeGrain>,
    has_since: bool,
    watermark_col: Option<ColumnId>,
    filter_shapes: Vec<(ColumnId, CompiledFilterShape)>,
    has_limit: bool,
}

struct CompiledPlan {
    plan: SqlPlan,
    params: Vec<SqlValue>,
    as_of: String,
    scope_mode: &'static str,
    params_canonical: Value,
    params_digest: String,
    watermark: Option<MetricWatermark>,
    grouped_limit: Option<usize>,
}

/// Strip an optional `"sha256:"` prefix, returning the bare lowercase hex digest.
pub fn strip_sha256_prefix(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// Compiled deterministic SQLite metric plan exposed for `#3158` attested computations.
pub struct CompiledMetric {
    pub summary: MetricSummary,
    pub as_of: String,
    pub scope_mode: &'static str,
    pub compiled_sql: String,
    pub compiled_sql_sha256: String,
    pub params_canonical: Value,
    pub params_digest: String,
    pub watermark: Option<MetricWatermark>,
    plan: SqlPlan,
    params: Vec<SqlValue>,
    grouped_limit: Option<usize>,
}

/// Result of executing a [`CompiledMetric`] against a SQLite connection.
pub struct ExecutedMetric {
    pub compiled: CompiledMetric,
    pub rows: Vec<Value>,
    pub truncated: bool,
    pub result_digest: String,
}

enum OrgSqlPlan {
    Builtin(SqlPlan),
    Custom(CustomMetricSqlPlan),
}

/// Compiled deterministic SQLite metric plan for either a built-in OR an
/// org-governed custom metric (`#3158` Slice 3a).
pub struct CompiledOrgMetric {
    pub summary: ResolvedMetricSummary,
    pub as_of: String,
    pub scope_mode: &'static str,
    pub compiled_sql: String,
    pub compiled_sql_sha256: String,
    pub params_canonical: Value,
    pub params_digest: String,
    pub watermark: Option<MetricWatermark>,
    pub stale: bool,
    plan: OrgSqlPlan,
    params: Vec<SqlValue>,
    grouped_limit: Option<usize>,
}

/// Result of executing a [`CompiledOrgMetric`] against a SQLite connection.
pub struct ExecutedOrgMetric {
    pub compiled: CompiledOrgMetric,
    pub rows: Vec<Value>,
    pub truncated: bool,
    pub result_digest: String,
}

fn render_metric_sql(plan: &SqlPlan) -> String {
    let mut select_exprs: Vec<String> = Vec::new();
    let mut group_exprs: Vec<String> = Vec::new();
    let mut order_exprs: Vec<String> = Vec::new();

    if let Some(grain) = plan.time_grain {
        let bucket = grain_bucket_expr(grain, plan.metric.default_time_dimension);
        select_exprs.push(format!("{bucket} AS time_bucket"));
        group_exprs.push(bucket);
        order_exprs.push("time_bucket ASC".into());
    }
    for &col in &plan.selected_dims {
        let cname = col_sql_lit(col);
        select_exprs.push(cname.to_string());
        group_exprs.push(cname.to_string());
        order_exprs.push(format!("{cname} ASC"));
    }

    match plan.metric.measure {
        MeasureAst::CountAll => {
            select_exprs.push("COUNT(*) AS metric_value".into());
        }
        MeasureAst::AvgDoneCycleDays => {
            select_exprs.push(
                "AVG(CASE WHEN unixepoch(completed_at) > unixepoch(created_at) \
                 THEN CAST(unixepoch(completed_at) - unixepoch(created_at) AS REAL) / 86400.0 \
                 ELSE 0.0 END) AS metric_value"
                    .into(),
            );
        }
        MeasureAst::SumEffectiveApiMicrousd => {
            select_exprs.push(format!("{EFFECTIVE_API_COST_EXPR_SQL} AS metric_value"));
        }
        MeasureAst::RatioCaseNeOverCount { col, .. } => {
            let cname = col_sql_lit(col);
            let num_expr = format!("COALESCE(SUM(CASE WHEN {cname} != ? THEN 1 ELSE 0 END), 0)");
            let den_expr = "COUNT(*)";
            select_exprs.push(format!("{num_expr} AS metric_num"));
            select_exprs.push(format!("{den_expr} AS metric_den"));
            select_exprs.push(format!("CAST({num_expr} AS REAL) / NULLIF({den_expr}, 0) AS metric_value"));
        }
        MeasureAst::RatioCaseEqOverIn { col, den_in, .. } => {
            let cname = col_sql_lit(col);
            let phs = sql_in_placeholders(den_in.len());
            let num_expr = format!("COALESCE(SUM(CASE WHEN {cname} = ? THEN 1 ELSE 0 END), 0)");
            let den_expr = format!("COALESCE(SUM(CASE WHEN {cname} IN ({phs}) THEN 1 ELSE 0 END), 0)");
            select_exprs.push(format!("{num_expr} AS metric_num"));
            select_exprs.push(format!("{den_expr} AS metric_den"));
            select_exprs.push(format!("CAST({num_expr} AS REAL) / NULLIF({den_expr}, 0) AS metric_value"));
        }
    }

    let mut where_clauses: Vec<String> = Vec::new();
    match plan.metric.dataset {
        DatasetId::ToolCalls => {
            let page_col = col_sql_lit(ColumnId::Page);
            let org_col = col_sql_lit(ColumnId::OrgId);
            let caller_col = col_sql_lit(ColumnId::Caller);
            where_clauses.push(format!("{page_col} = 0"));
            where_clauses.push(format!("({org_col} = ? AND (? OR {caller_col} = ?))"));
        }
        DatasetId::CostEvents => {
            let org_col = col_sql_lit(ColumnId::OrgId);
            let pk_col = col_sql_lit(ColumnId::PrincipalKind);
            let pid_col = col_sql_lit(ColumnId::PrincipalId);
            where_clauses.push(format!("({org_col} = ? AND (? OR ({pk_col} = ? AND {pid_col} = ?)))"));
        }
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => {
            let org_col = col_sql_lit(ColumnId::OrgId);
            where_clauses.push(format!("{org_col} = ?"));
        }
    }

    for bf in plan.metric.base_filters {
        match *bf {
            BaseFilter::EqText(col, _) => {
                where_clauses.push(format!("{} = ?", col_sql_lit(col)));
            }
            BaseFilter::IsNotNull(col) => {
                where_clauses.push(format!("{} IS NOT NULL", col_sql_lit(col)));
            }
        }
    }

    let time_col = col_sql_lit(plan.metric.default_time_dimension);
    where_clauses.push(format!("{time_col} <= ?"));
    if plan.has_since {
        where_clauses.push(format!("{time_col} >= ?"));
    }
    if let Some(wm_col) = plan.watermark_col {
        where_clauses.push(format!("{} <= ?", col_sql_lit(wm_col)));
    }

    for &(col, shape) in &plan.filter_shapes {
        let cname = col_sql_lit(col);
        match shape {
            CompiledFilterShape::Eq => where_clauses.push(format!("{cname} = ?")),
            CompiledFilterShape::Gte => where_clauses.push(format!("{cname} >= ?")),
            CompiledFilterShape::Lt => where_clauses.push(format!("{cname} < ?")),
            CompiledFilterShape::In(n) => {
                let phs = sql_in_placeholders(n);
                where_clauses.push(format!("{cname} IN ({phs})"));
            }
            CompiledFilterShape::IsNull => where_clauses.push(format!("{cname} IS NULL")),
            CompiledFilterShape::IsNotNull => where_clauses.push(format!("{cname} IS NOT NULL")),
        }
    }

    let mut sql = format!(
        "SELECT {} FROM {} WHERE {}",
        select_exprs.join(", "),
        table_sql_lit(plan.metric.dataset),
        where_clauses.join(" AND ")
    );
    if !group_exprs.is_empty() {
        let _ = write!(sql, " GROUP BY {}", group_exprs.join(", "));
        let _ = write!(sql, " ORDER BY {}", order_exprs.join(", "));
    }
    if plan.has_limit {
        sql.push_str(" LIMIT ?");
    }
    sql
}

fn resolve_allowed_dimension(m: &BuiltinMetric, name: &str) -> UaResult<ColumnId> {
    m.dimensions.iter().copied().find(|c| c.sql_name() == name).ok_or_else(|| {
        UaError::invalid_code(
            "dimension_not_allowed",
            format!("dimension '{name}' is not allowed on metric '{}'", m.name),
        )
    })
}

fn parse_rfc3339_canonical(label: &str, raw: &str) -> UaResult<String> {
    let ts = parse_ts(raw).ok_or_else(|| {
        UaError::invalid(format!("{label} must be a valid RFC 3339 timestamp with UTC offset, got '{raw}'"))
    })?;
    Ok(format_ts(ts))
}

fn bind_scalar_operand(col: ColumnId, val: &Value) -> UaResult<(SqlValue, Value)> {
    match col.kind() {
        ColKind::Ts => {
            let s = val.as_str().ok_or_else(|| {
                UaError::invalid(format!(
                    "filter on time dimension '{}' requires an RFC 3339 string",
                    col.sql_name()
                ))
            })?;
            let canon = parse_rfc3339_canonical(col.sql_name(), s)?;
            Ok((SqlValue::Text(canon.clone()), Value::String(canon)))
        }
        ColKind::Int => {
            let n = val.as_i64().ok_or_else(|| {
                UaError::invalid(format!(
                    "filter on integer dimension '{}' requires an integer",
                    col.sql_name()
                ))
            })?;
            Ok((SqlValue::Integer(n), json!(n)))
        }
        ColKind::Text => match val {
            Value::String(s) => Ok((SqlValue::Text(s.clone()), Value::String(s.clone()))),
            Value::Number(n) => {
                let s = n.to_string();
                Ok((SqlValue::Text(s.clone()), Value::String(s)))
            }
            Value::Bool(b) => {
                let s = b.to_string();
                Ok((SqlValue::Text(s.clone()), Value::String(s)))
            }
            _ => Err(UaError::invalid(format!(
                "filter on dimension '{}' requires a scalar operand",
                col.sql_name()
            ))),
        },
    }
}

fn compile_plan(req: &MetricQueryRequest, scope: &MetricScope, now: Timestamp) -> UaResult<CompiledPlan> {
    let found = find_metric(&req.metric)?;
    let m = found.metric;

    // OKF stage-1 guard: refuse version hash mismatch up front.
    if let Some(want) = req.semantic_model_version.as_deref()
        && want != found.catalog.semantic_model_version
    {
        return Err(UaError::invalid_code(
            "metric_version_mismatch",
            format!(
                "requested semantic_model_version '{want}' does not match published '{}'",
                found.catalog.semantic_model_version
            ),
        ));
    }

    // OKF stage-2 guard: resolve and deduplicate requested dimensions.
    let mut selected_dims: Vec<ColumnId> = Vec::with_capacity(req.dimensions.len());
    for dim_name in &req.dimensions {
        let col = resolve_allowed_dimension(m, dim_name)?;
        if !selected_dims.contains(&col) {
            selected_dims.push(col);
        }
    }

    // Validate time_grain against allow-list and default_time_dimension.
    if let Some(grain) = req.time_grain {
        if !m.dimensions.contains(&m.default_time_dimension) {
            return Err(UaError::invalid_code(
                "dimension_not_allowed",
                format!(
                    "time_grain requires default_time_dimension '{}' in metric '{}' dimensions",
                    m.default_time_dimension.sql_name(),
                    m.name
                ),
            ));
        }
        if !m.allowed_grains.contains(&grain) {
            return Err(UaError::invalid(format!(
                "time_grain '{}' is not allowed on metric '{}'",
                grain.as_str(),
                m.name
            )));
        }
    }

    if req.filters.len() > MAX_FILTERS {
        return Err(UaError::invalid(format!("at most {MAX_FILTERS} filters are allowed per query")));
    }

    let as_of = match req.as_of.as_deref() {
        Some(raw) => parse_rfc3339_canonical("as_of", raw)?,
        None => format_ts(now),
    };
    let since = req.since.as_deref().map(|raw| parse_rfc3339_canonical("since", raw)).transpose()?;

    let scope_mode = scope.scope_mode(m.dataset);
    let is_grouped = !selected_dims.is_empty() || req.time_grain.is_some();
    let grouped_limit = if is_grouped { Some(req.limit.unwrap_or(100).clamp(1, 1000)) } else { None };

    let mut params: Vec<SqlValue> = Vec::new();

    // Measure parameters (matching render_metric_sql SELECT order).
    match m.measure {
        MeasureAst::CountAll | MeasureAst::AvgDoneCycleDays => {}
        MeasureAst::SumEffectiveApiMicrousd => {
            params.push(SqlValue::Text(as_of.clone()));
        }
        MeasureAst::RatioCaseNeOverCount { not_eq, .. } => {
            params.push(SqlValue::Text(not_eq.to_string()));
            params.push(SqlValue::Text(not_eq.to_string()));
        }
        MeasureAst::RatioCaseEqOverIn { num_eq, den_in, .. } => {
            params.push(SqlValue::Text(num_eq.to_string()));
            for v in den_in {
                params.push(SqlValue::Text((*v).to_string()));
            }
            params.push(SqlValue::Text(num_eq.to_string()));
            for v in den_in {
                params.push(SqlValue::Text((*v).to_string()));
            }
        }
    }

    // Mandatory visibility & dataset fence parameters (always injected before aggregation).
    match m.dataset {
        DatasetId::ToolCalls => {
            params.push(SqlValue::Text(scope.org_id.clone()));
            params.push(SqlValue::Integer(i64::from(scope.unrestricted)));
            params.push(scope.own_caller.clone().map_or(SqlValue::Null, SqlValue::Text));
        }
        DatasetId::CostEvents => {
            if !scope.cost_operator && scope.own_principal.is_none() {
                return Err(UaError::denied(
                    "cost_scope_required",
                    "cost_events metrics require either cost_operator authority or a bound principal",
                ));
            }
            params.push(SqlValue::Text(scope.org_id.clone()));
            params.push(SqlValue::Integer(i64::from(scope.cost_operator)));
            match &scope.own_principal {
                Some((k, id)) => {
                    params.push(SqlValue::Text(k.clone()));
                    params.push(SqlValue::Text(id.clone()));
                }
                None => {
                    params.push(SqlValue::Null);
                    params.push(SqlValue::Null);
                }
            }
        }
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => {
            params.push(SqlValue::Text(scope.org_id.clone()));
        }
    }

    // Definition base filter parameters.
    for bf in m.base_filters {
        if let BaseFilter::EqText(_, val) = *bf {
            params.push(SqlValue::Text(val.to_string()));
        }
    }

    // Mandatory as_of upper bound and optional since lower bound on default_time_dimension.
    params.push(SqlValue::Text(as_of.clone()));
    if let Some(ref s) = since {
        params.push(SqlValue::Text(s.clone()));
    }

    // Optional append-only monotonic watermark (`#3158` replay boundary).
    let mut canonical_watermark = Value::Null;
    let mut watermark_col = None;
    if let Some(ref wm) = req.watermark {
        let wm_col = m.dataset.watermark_col().ok_or_else(|| {
            UaError::invalid(format!(
                "dataset '{}' does not support a monotonic integer watermark",
                m.dataset.as_str()
            ))
        })?;
        if wm.table != m.dataset.as_str() {
            return Err(UaError::invalid(format!(
                "watermark table '{}' does not match metric dataset '{}'",
                wm.table,
                m.dataset.as_str()
            )));
        }
        params.push(SqlValue::Integer(wm.max_id));
        watermark_col = Some(wm_col);
        canonical_watermark = json!({ "table": wm.table, "max_id": wm.max_id });
    }

    // Caller structured filters (validated against allow-list; operands strictly bound).
    let mut filter_shapes: Vec<(ColumnId, CompiledFilterShape)> = Vec::with_capacity(req.filters.len());
    let mut canonical_filters: Vec<Value> = Vec::with_capacity(req.filters.len());
    for f in &req.filters {
        let col = resolve_allowed_dimension(m, &f.dimension)?;
        let cname = col_sql_lit(col);
        match f.op {
            FilterOp::Eq => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'eq' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                filter_shapes.push((col, CompiledFilterShape::Eq));
                canonical_filters.push(json!({ "dimension": cname, "op": "eq", "operand": canon_v }));
            }
            FilterOp::Gte => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'gte' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                filter_shapes.push((col, CompiledFilterShape::Gte));
                canonical_filters.push(json!({ "dimension": cname, "op": "gte", "operand": canon_v }));
            }
            FilterOp::Lt => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'lt' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                filter_shapes.push((col, CompiledFilterShape::Lt));
                canonical_filters.push(json!({ "dimension": cname, "op": "lt", "operand": canon_v }));
            }
            FilterOp::In => {
                let arr = f.operand.as_ref().and_then(Value::as_array).ok_or_else(|| {
                    UaError::invalid(format!(
                        "filter op 'in' on '{cname}' requires a non-empty array operand"
                    ))
                })?;
                if arr.is_empty() || arr.len() > MAX_IN_OPERANDS {
                    return Err(UaError::invalid(format!(
                        "filter op 'in' on '{cname}' requires 1..={MAX_IN_OPERANDS} elements"
                    )));
                }
                let mut canon_items = Vec::with_capacity(arr.len());
                for item in arr {
                    let (sql_v, canon_v) = bind_scalar_operand(col, item)?;
                    params.push(sql_v);
                    canon_items.push(canon_v);
                }
                filter_shapes.push((col, CompiledFilterShape::In(arr.len())));
                canonical_filters.push(json!({ "dimension": cname, "op": "in", "operand": canon_items }));
            }
            FilterOp::IsNull => {
                let is_null = match &f.operand {
                    None => true,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(UaError::invalid(format!(
                            "filter op 'is_null' on '{cname}' accepts an optional boolean operand"
                        )));
                    }
                };
                filter_shapes.push((
                    col,
                    if is_null { CompiledFilterShape::IsNull } else { CompiledFilterShape::IsNotNull },
                ));
                canonical_filters.push(json!({ "dimension": cname, "op": "is_null", "operand": is_null }));
            }
        }
    }

    if let Some(lim) = grouped_limit {
        params.push(SqlValue::Integer((lim + 1) as i64));
    }

    let scope_canon = match m.dataset {
        DatasetId::ToolCalls => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
            "caller": if scope.unrestricted { Value::Null } else { json!(scope.own_caller) },
        }),
        DatasetId::CostEvents => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
            "principal_kind": if scope.cost_operator { Value::Null } else { json!(scope.own_principal.as_ref().map(|(k, _)| k.as_str())) },
            "principal_id": if scope.cost_operator { Value::Null } else { json!(scope.own_principal.as_ref().map(|(_, id)| id.as_str())) },
        }),
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
        }),
    };
    let params_canon = json!({
        "metric": m.name,
        "semantic_model": found.model_name,
        "semantic_model_version": found.catalog.semantic_model_version,
        "dimensions": selected_dims.iter().map(|c| c.sql_name()).collect::<Vec<_>>(),
        "time_grain": req.time_grain.map(TimeGrain::as_str),
        "filters": canonical_filters,
        "since": since,
        "as_of": as_of,
        "limit": grouped_limit,
        "watermark": canonical_watermark,
        "scope": scope_canon,
    });
    let params_digest = canonical_sha256(&params_canon);

    Ok(CompiledPlan {
        plan: SqlPlan {
            metric: m,
            model_name: found.model_name,
            catalog: found.catalog,
            selected_dims,
            time_grain: req.time_grain,
            has_since: since.is_some(),
            watermark_col,
            filter_shapes,
            has_limit: grouped_limit.is_some(),
        },
        params,
        as_of,
        scope_mode,
        params_canonical: params_canon,
        params_digest,
        watermark: req.watermark.clone(),
        grouped_limit,
    })
}

/// Read the current monotonic integer watermark for an append-mostly dataset
/// inside the caller's read transaction (`#3158` replay boundary). Returns
/// `Ok(None)` for mutable-state datasets or when an in-flight `tool_calls`
/// reservation (`outcome = 'running'`) exists in `org_id` at or below the
/// watermark, because `record_call` later updates or deletes those rows.
pub fn read_dataset_watermark(
    conn: &Connection,
    org_id: &str,
    dataset: DatasetId,
) -> UaResult<Option<MetricWatermark>> {
    match dataset {
        DatasetId::ToolCalls => {
            let max_id: i64 = conn.query_row(
                "SELECT COALESCE(MAX(id), 0) FROM tool_calls WHERE org_id = ?1",
                [org_id],
                |r| r.get(0),
            )?;
            let has_running: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM tool_calls \
                 WHERE org_id = ?1 AND id <= ?2 AND outcome = 'running')",
                (org_id, max_id),
                |r| r.get(0),
            )?;
            if has_running {
                return Ok(None);
            }
            Ok(Some(MetricWatermark { table: "tool_calls".into(), max_id }))
        }
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals | DatasetId::CostEvents => Ok(None),
    }
}

/// Compile a metric query into a deterministic [`CompiledMetric`] without executing it.
pub fn compile_metric(
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<CompiledMetric> {
    let compiled = compile_plan(req, scope, now)?;
    let summary = resolve_metric(compiled.plan.metric.name, None)?;
    let compiled_sql = render_metric_sql(&compiled.plan);
    let compiled_sql_sha256 = hex::encode(Sha256::digest(compiled_sql.as_bytes()));
    Ok(CompiledMetric {
        summary,
        as_of: compiled.as_of,
        scope_mode: compiled.scope_mode,
        compiled_sql,
        compiled_sql_sha256,
        params_canonical: compiled.params_canonical,
        params_digest: compiled.params_digest,
        watermark: compiled.watermark,
        plan: compiled.plan,
        params: compiled.params,
        grouped_limit: compiled.grouped_limit,
    })
}

/// Execute a pre-compiled deterministic [`CompiledMetric`] on the supplied SQLite connection.
pub fn run_compiled_metric(conn: &Connection, compiled: CompiledMetric) -> UaResult<ExecutedMetric> {
    let (rows, truncated) =
        run_builtin_sql_plan(conn, &compiled.plan, &compiled.params, compiled.grouped_limit)?;
    let result_digest = canonical_sha256(&Value::Array(rows.clone()));
    Ok(ExecutedMetric { compiled, rows, truncated, result_digest })
}

fn run_builtin_sql_plan(
    conn: &Connection,
    plan: &SqlPlan,
    params: &[SqlValue],
    grouped_limit: Option<usize>,
) -> UaResult<(Vec<Value>, bool)> {
    let sql = render_metric_sql(plan);
    let mut stmt = conn.prepare(&sql)?;
    let has_bucket = plan.time_grain.is_some();
    let dim_offset = usize::from(has_bucket);
    let measure_offset = dim_offset + plan.selected_dims.len();
    let is_ratio = plan.metric.measure.is_ratio();

    let mut rows: Vec<Value> = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let mut dims = Map::new();
            if has_bucket {
                dims.insert("time_bucket".into(), value_ref_to_json(row.get_ref(0)?));
            }
            for (i, col) in plan.selected_dims.iter().enumerate() {
                dims.insert(col.sql_name().into(), value_ref_to_json(row.get_ref(dim_offset + i)?));
            }
            let mut item = Map::new();
            item.insert("dimensions".into(), Value::Object(dims));
            if is_ratio {
                let num = value_ref_to_json(row.get_ref(measure_offset)?);
                let den = value_ref_to_json(row.get_ref(measure_offset + 1)?);
                let val = value_ref_to_json(row.get_ref(measure_offset + 2)?);
                item.insert("numerator".into(), num);
                item.insert("denominator".into(), den);
                item.insert("value".into(), val);
            } else {
                let val = value_ref_to_json(row.get_ref(measure_offset)?);
                item.insert("value".into(), val);
            }
            Ok(Value::Object(item))
        })?
        .collect::<Result<_, _>>()?;

    let truncated = match grouped_limit {
        Some(lim) if rows.len() > lim => {
            rows.truncate(lim);
            true
        }
        _ => false,
    };

    Ok((rows, truncated))
}

/// Compile a metric query without executing it (`metric_query` with `explain = true`).
pub fn explain_metric(req: &MetricQueryRequest, scope: &MetricScope, now: Timestamp) -> UaResult<Value> {
    let compiled = compile_plan(req, scope, now)?;
    let sql = render_metric_sql(&compiled.plan);
    Ok(json!({
        "metric": compiled.plan.metric.name,
        "semantic_model": compiled.plan.model_name,
        "semantic_model_version": compiled.plan.catalog.semantic_model_version,
        "as_of": compiled.as_of,
        "scope_mode": compiled.scope_mode,
        "compiled_sql": sql,
        "bound_param_count": compiled.params.len(),
        "params_digest": compiled.params_digest,
    }))
}

fn value_ref_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Value::String(hex::encode(bytes)),
    }
}

/// Compile and execute a built-in metric query inside a single SQLite read connection.
pub fn execute_metric(
    conn: &Connection,
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<Value> {
    let compiled = compile_metric(req, scope, now)?;
    let exec = run_compiled_metric(conn, compiled)?;
    Ok(json!({
        "metric": exec.compiled.summary.name,
        "semantic_model": exec.compiled.summary.semantic_model,
        "semantic_model_version": exec.compiled.summary.semantic_model_version,
        "as_of": exec.compiled.as_of,
        "scope_mode": exec.compiled.scope_mode,
        "compiled_sql": exec.compiled.compiled_sql,
        "params_digest": exec.compiled.params_digest,
        "result_digest": exec.result_digest,
        "rows": exec.rows,
        "truncated": exec.truncated,
        "stale": false,
    }))
}

// ── Org-governed custom metric_definitions compilation & execution (#3123 S3) ─

#[derive(Debug, Clone)]
struct CustomSimpleMeasurePlan {
    agg: CustomAgg,
    column: Option<ColumnId>,
    expr: Option<NamedExpr>,
    filter_shape: Option<(ColumnId, CompiledFilterShape)>,
}

#[derive(Debug, Clone)]
enum CustomMeasurePlan {
    Simple(CustomSimpleMeasurePlan),
    Ratio { numerator: CustomSimpleMeasurePlan, denominator: CustomSimpleMeasurePlan },
}

/// Pure enum-only SQL plan for an org-governed custom metric (zero `String`
/// fields from the request or definition, so SQL generation is statically
/// separated from bound parameter values — matching [`MetricSqlPlan`]).
#[derive(Debug, Clone)]
struct CustomMetricSqlPlan {
    dataset: DatasetId,
    measure: CustomMeasurePlan,
    selected_dims: Vec<ColumnId>,
    time_grain: Option<TimeGrain>,
    default_time_dimension: ColumnId,
    base_filter_shapes: Vec<(ColumnId, CompiledFilterShape)>,
    has_since: bool,
    watermark_col: Option<ColumnId>,
    caller_filter_shapes: Vec<(ColumnId, CompiledFilterShape)>,
    has_limit: bool,
}

fn validated_filter_shape(f: &ValidatedFilter) -> (ColumnId, CompiledFilterShape) {
    match f {
        ValidatedFilter::EqText(c, _) | ValidatedFilter::EqInt(c, _) => (*c, CompiledFilterShape::Eq),
        ValidatedFilter::GteText(c, _) | ValidatedFilter::GteInt(c, _) => (*c, CompiledFilterShape::Gte),
        ValidatedFilter::LtText(c, _) | ValidatedFilter::LtInt(c, _) => (*c, CompiledFilterShape::Lt),
        ValidatedFilter::InText(c, items) => (*c, CompiledFilterShape::In(items.len())),
        ValidatedFilter::InInt(c, items) => (*c, CompiledFilterShape::In(items.len())),
        ValidatedFilter::IsNull(c) => (*c, CompiledFilterShape::IsNull),
        ValidatedFilter::IsNotNull(c) => (*c, CompiledFilterShape::IsNotNull),
    }
}

fn push_validated_filter_params(f: &ValidatedFilter, params: &mut Vec<SqlValue>) {
    match f {
        ValidatedFilter::EqText(_, s) | ValidatedFilter::GteText(_, s) | ValidatedFilter::LtText(_, s) => {
            params.push(SqlValue::Text(s.clone()));
        }
        ValidatedFilter::EqInt(_, n) | ValidatedFilter::GteInt(_, n) | ValidatedFilter::LtInt(_, n) => {
            params.push(SqlValue::Integer(*n));
        }
        ValidatedFilter::InText(_, items) => {
            for s in items {
                params.push(SqlValue::Text(s.clone()));
            }
        }
        ValidatedFilter::InInt(_, items) => {
            for n in items {
                params.push(SqlValue::Integer(*n));
            }
        }
        ValidatedFilter::IsNull(_) | ValidatedFilter::IsNotNull(_) => {}
    }
}

fn render_filter_shape_sql(col: ColumnId, shape: CompiledFilterShape) -> String {
    let cname = col_sql_lit(col);
    match shape {
        CompiledFilterShape::Eq => format!("{cname} = ?"),
        CompiledFilterShape::Gte => format!("{cname} >= ?"),
        CompiledFilterShape::Lt => format!("{cname} < ?"),
        CompiledFilterShape::In(n) => format!("{cname} IN ({})", sql_in_placeholders(n)),
        CompiledFilterShape::IsNull => format!("{cname} IS NULL"),
        CompiledFilterShape::IsNotNull => format!("{cname} IS NOT NULL"),
    }
}

fn simple_measure_plan(m: &ValidatedSimpleMeasure) -> CustomSimpleMeasurePlan {
    CustomSimpleMeasurePlan {
        agg: m.agg,
        column: m.column,
        expr: m.expr,
        filter_shape: m.filter.as_ref().map(validated_filter_shape),
    }
}

fn push_simple_measure_params(m: &ValidatedSimpleMeasure, as_of: &str, params: &mut Vec<SqlValue>) {
    if let Some(NamedExpr::EffectiveApiCostMicrousd) = m.expr {
        params.push(SqlValue::Text(as_of.to_string()));
        return;
    }
    if let Some(ref f) = m.filter {
        push_validated_filter_params(f, params);
    }
}

fn render_custom_simple_measure_sql(m: &CustomSimpleMeasurePlan) -> String {
    if let Some(expr) = m.expr {
        match expr {
            NamedExpr::EffectiveApiCostMicrousd => {
                return EFFECTIVE_API_COST_EXPR_SQL.to_string();
            }
            NamedExpr::NonnegDaysBetweenCreatedCompleted => {
                let inner = "CASE WHEN unixepoch(completed_at) > unixepoch(created_at) \
                    THEN CAST(unixepoch(completed_at) - unixepoch(created_at) AS REAL) / 86400.0 \
                    ELSE 0.0 END";
                let guarded = match m.filter_shape {
                    Some((col, shape)) => {
                        let cond = render_filter_shape_sql(col, shape);
                        format!("CASE WHEN ({cond}) THEN ({inner}) ELSE NULL END")
                    }
                    None => inner.to_string(),
                };
                return match m.agg {
                    CustomAgg::Avg => format!("AVG({guarded})"),
                    CustomAgg::Sum => format!("COALESCE(SUM({guarded}), 0.0)"),
                    CustomAgg::Min => format!("MIN({guarded})"),
                    CustomAgg::Max => format!("MAX({guarded})"),
                    _ => unreachable!("validated by validate_simple_measure"),
                };
            }
        }
    }

    match m.agg {
        CustomAgg::Count => match m.filter_shape {
            Some((col, shape)) => {
                let cond = render_filter_shape_sql(col, shape);
                format!("COALESCE(SUM(CASE WHEN ({cond}) THEN 1 ELSE 0 END), 0)")
            }
            None => "COUNT(*)".to_string(),
        },
        CustomAgg::CountDistinct => {
            let col = col_sql_lit(m.column.expect("validated column"));
            match m.filter_shape {
                Some((fcol, shape)) => {
                    let cond = render_filter_shape_sql(fcol, shape);
                    format!("COUNT(DISTINCT CASE WHEN ({cond}) THEN {col} ELSE NULL END)")
                }
                None => format!("COUNT(DISTINCT {col})"),
            }
        }
        CustomAgg::Sum => {
            let col = col_sql_lit(m.column.expect("validated column"));
            match m.filter_shape {
                Some((fcol, shape)) => {
                    let cond = render_filter_shape_sql(fcol, shape);
                    format!("COALESCE(SUM(CASE WHEN ({cond}) THEN {col} ELSE 0 END), 0)")
                }
                None => format!("COALESCE(SUM({col}), 0)"),
            }
        }
        CustomAgg::Avg => {
            let col = col_sql_lit(m.column.expect("validated column"));
            match m.filter_shape {
                Some((fcol, shape)) => {
                    let cond = render_filter_shape_sql(fcol, shape);
                    format!("AVG(CASE WHEN ({cond}) THEN {col} ELSE NULL END)")
                }
                None => format!("AVG({col})"),
            }
        }
        CustomAgg::Min => {
            let col = col_sql_lit(m.column.expect("validated column"));
            match m.filter_shape {
                Some((fcol, shape)) => {
                    let cond = render_filter_shape_sql(fcol, shape);
                    format!("MIN(CASE WHEN ({cond}) THEN {col} ELSE NULL END)")
                }
                None => format!("MIN({col})"),
            }
        }
        CustomAgg::Max => {
            let col = col_sql_lit(m.column.expect("validated column"));
            match m.filter_shape {
                Some((fcol, shape)) => {
                    let cond = render_filter_shape_sql(fcol, shape);
                    format!("MAX(CASE WHEN ({cond}) THEN {col} ELSE NULL END)")
                }
                None => format!("MAX({col})"),
            }
        }
    }
}

fn render_custom_metric_sql(plan: &CustomMetricSqlPlan) -> String {
    let mut select_exprs: Vec<String> = Vec::new();
    let mut group_exprs: Vec<String> = Vec::new();
    let mut order_exprs: Vec<String> = Vec::new();

    if let Some(grain) = plan.time_grain {
        let bucket = grain_bucket_expr(grain, plan.default_time_dimension);
        select_exprs.push(format!("{bucket} AS time_bucket"));
        group_exprs.push(bucket);
        order_exprs.push("time_bucket ASC".into());
    }
    for &col in &plan.selected_dims {
        let cname = col_sql_lit(col);
        select_exprs.push(cname.to_string());
        group_exprs.push(cname.to_string());
        order_exprs.push(format!("{cname} ASC"));
    }

    match &plan.measure {
        CustomMeasurePlan::Simple(s) => {
            let expr = render_custom_simple_measure_sql(s);
            select_exprs.push(format!("{expr} AS metric_value"));
        }
        CustomMeasurePlan::Ratio { numerator, denominator } => {
            let num_expr = render_custom_simple_measure_sql(numerator);
            let den_expr = render_custom_simple_measure_sql(denominator);
            select_exprs.push(format!("{num_expr} AS metric_num"));
            select_exprs.push(format!("{den_expr} AS metric_den"));
            select_exprs.push(format!("CAST({num_expr} AS REAL) / NULLIF({den_expr}, 0) AS metric_value"));
        }
    }

    let mut where_clauses: Vec<String> = Vec::new();
    match plan.dataset {
        DatasetId::ToolCalls => {
            let page_col = col_sql_lit(ColumnId::Page);
            let org_col = col_sql_lit(ColumnId::OrgId);
            let caller_col = col_sql_lit(ColumnId::Caller);
            where_clauses.push(format!("{page_col} = 0"));
            where_clauses.push(format!("({org_col} = ? AND (? OR {caller_col} = ?))"));
        }
        DatasetId::CostEvents => {
            let org_col = col_sql_lit(ColumnId::OrgId);
            let pk_col = col_sql_lit(ColumnId::PrincipalKind);
            let pid_col = col_sql_lit(ColumnId::PrincipalId);
            where_clauses.push(format!("({org_col} = ? AND (? OR ({pk_col} = ? AND {pid_col} = ?)))"));
        }
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => {
            let org_col = col_sql_lit(ColumnId::OrgId);
            where_clauses.push(format!("{org_col} = ?"));
        }
    }

    for &(col, shape) in &plan.base_filter_shapes {
        where_clauses.push(render_filter_shape_sql(col, shape));
    }

    let time_col = col_sql_lit(plan.default_time_dimension);
    where_clauses.push(format!("{time_col} <= ?"));
    if plan.has_since {
        where_clauses.push(format!("{time_col} >= ?"));
    }
    if let Some(wm_col) = plan.watermark_col {
        let wcol = col_sql_lit(wm_col);
        where_clauses.push(format!("{wcol} <= ?"));
    }

    for &(col, shape) in &plan.caller_filter_shapes {
        where_clauses.push(render_filter_shape_sql(col, shape));
    }

    let mut sql = format!(
        "SELECT {} FROM {} WHERE {}",
        select_exprs.join(", "),
        table_sql_lit(plan.dataset),
        where_clauses.join(" AND ")
    );
    if !group_exprs.is_empty() {
        let _ = write!(sql, " GROUP BY {}", group_exprs.join(", "));
        let _ = write!(sql, " ORDER BY {}", order_exprs.join(", "));
    }
    if plan.has_limit {
        sql.push_str(" LIMIT ?");
    }
    sql
}

struct CompiledCustomQuery {
    plan: CustomMetricSqlPlan,
    params: Vec<SqlValue>,
    as_of: String,
    scope_mode: &'static str,
    params_canonical: Value,
    params_digest: String,
    watermark: Option<MetricWatermark>,
    grouped_limit: Option<usize>,
    stale: bool,
}

fn compile_custom_query(
    row: &MetricDefinitionRow,
    spec: &ValidatedCustomSpec,
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<CompiledCustomQuery> {
    let mut selected_dims: Vec<ColumnId> = Vec::with_capacity(req.dimensions.len());
    for dim_name in &req.dimensions {
        let col = spec.dimensions.iter().copied().find(|c| c.sql_name() == dim_name).ok_or_else(|| {
            UaError::invalid_code(
                "dimension_not_allowed",
                format!("dimension '{dim_name}' is not allowed on metric '{}'", row.name),
            )
        })?;
        if !selected_dims.contains(&col) {
            selected_dims.push(col);
        }
    }
    if let Some(grain) = req.time_grain
        && !spec.allowed_grains.contains(&grain)
    {
        return Err(UaError::invalid(format!(
            "time_grain '{}' is not allowed on metric '{}'",
            grain.as_str(),
            row.name
        )));
    }
    if req.filters.len() > MAX_FILTERS {
        return Err(UaError::invalid(format!("at most {MAX_FILTERS} filters are allowed per query")));
    }

    let as_of = match req.as_of.as_deref() {
        Some(raw) => parse_rfc3339_canonical("as_of", raw)?,
        None => format_ts(now),
    };
    let since = req.since.as_deref().map(|raw| parse_rfc3339_canonical("since", raw)).transpose()?;

    let scope_mode = scope.scope_mode(spec.dataset);
    let is_grouped = !selected_dims.is_empty() || req.time_grain.is_some();
    let grouped_limit = if is_grouped { Some(req.limit.unwrap_or(100).clamp(1, 1000)) } else { None };

    let mut params: Vec<SqlValue> = Vec::new();
    let measure_plan = match &spec.measure {
        ValidatedMeasure::Simple(s) => {
            push_simple_measure_params(s, &as_of, &mut params);
            CustomMeasurePlan::Simple(simple_measure_plan(s))
        }
        ValidatedMeasure::Ratio { numerator, denominator } => {
            push_simple_measure_params(numerator, &as_of, &mut params);
            push_simple_measure_params(denominator, &as_of, &mut params);
            push_simple_measure_params(numerator, &as_of, &mut params);
            push_simple_measure_params(denominator, &as_of, &mut params);
            CustomMeasurePlan::Ratio {
                numerator: simple_measure_plan(numerator),
                denominator: simple_measure_plan(denominator),
            }
        }
    };

    match spec.dataset {
        DatasetId::ToolCalls => {
            params.push(SqlValue::Text(scope.org_id.clone()));
            params.push(SqlValue::Integer(i64::from(scope.unrestricted)));
            params.push(scope.own_caller.clone().map_or(SqlValue::Null, SqlValue::Text));
        }
        DatasetId::CostEvents => {
            if !scope.cost_operator && scope.own_principal.is_none() {
                return Err(UaError::denied(
                    "cost_scope_required",
                    "cost_events metrics require either cost_operator authority or a bound principal",
                ));
            }
            params.push(SqlValue::Text(scope.org_id.clone()));
            params.push(SqlValue::Integer(i64::from(scope.cost_operator)));
            match &scope.own_principal {
                Some((k, id)) => {
                    params.push(SqlValue::Text(k.clone()));
                    params.push(SqlValue::Text(id.clone()));
                }
                None => {
                    params.push(SqlValue::Null);
                    params.push(SqlValue::Null);
                }
            }
        }
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => {
            params.push(SqlValue::Text(scope.org_id.clone()));
        }
    }

    let mut base_filter_shapes = Vec::with_capacity(spec.base_filters.len());
    for bf in &spec.base_filters {
        base_filter_shapes.push(validated_filter_shape(bf));
        push_validated_filter_params(bf, &mut params);
    }

    params.push(SqlValue::Text(as_of.clone()));
    if let Some(ref s) = since {
        params.push(SqlValue::Text(s.clone()));
    }

    // Optional append-only monotonic watermark (`#3158` replay boundary).
    let mut canonical_watermark = Value::Null;
    let mut watermark_col = None;
    if let Some(ref wm) = req.watermark {
        let wm_col = spec.dataset.watermark_col().ok_or_else(|| {
            UaError::invalid(format!(
                "dataset '{}' does not support a monotonic integer watermark",
                spec.dataset.as_str()
            ))
        })?;
        if wm.table != spec.dataset.as_str() {
            return Err(UaError::invalid(format!(
                "watermark table '{}' does not match metric dataset '{}'",
                wm.table,
                spec.dataset.as_str()
            )));
        }
        params.push(SqlValue::Integer(wm.max_id));
        watermark_col = Some(wm_col);
        canonical_watermark = json!({ "table": wm.table, "max_id": wm.max_id });
    }

    let mut caller_filter_shapes = Vec::with_capacity(req.filters.len());
    let mut canonical_filters: Vec<Value> = Vec::with_capacity(req.filters.len());
    for f in &req.filters {
        let col = spec.dimensions.iter().copied().find(|c| c.sql_name() == f.dimension).ok_or_else(|| {
            UaError::invalid_code(
                "dimension_not_allowed",
                format!("dimension '{}' is not allowed on metric '{}'", f.dimension, row.name),
            )
        })?;
        let cname = col_sql_lit(col);
        match f.op {
            FilterOp::Eq => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'eq' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                caller_filter_shapes.push((col, CompiledFilterShape::Eq));
                canonical_filters.push(json!({ "dimension": cname, "op": "eq", "operand": canon_v }));
            }
            FilterOp::Gte => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'gte' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                caller_filter_shapes.push((col, CompiledFilterShape::Gte));
                canonical_filters.push(json!({ "dimension": cname, "op": "gte", "operand": canon_v }));
            }
            FilterOp::Lt => {
                let raw = f.operand.as_ref().ok_or_else(|| {
                    UaError::invalid(format!("filter op 'lt' on '{cname}' requires an operand"))
                })?;
                let (sql_v, canon_v) = bind_scalar_operand(col, raw)?;
                params.push(sql_v);
                caller_filter_shapes.push((col, CompiledFilterShape::Lt));
                canonical_filters.push(json!({ "dimension": cname, "op": "lt", "operand": canon_v }));
            }
            FilterOp::In => {
                let arr = f.operand.as_ref().and_then(Value::as_array).ok_or_else(|| {
                    UaError::invalid(format!(
                        "filter op 'in' on '{cname}' requires a non-empty array operand"
                    ))
                })?;
                if arr.is_empty() || arr.len() > MAX_IN_OPERANDS {
                    return Err(UaError::invalid(format!(
                        "filter op 'in' on '{cname}' requires 1..={MAX_IN_OPERANDS} elements"
                    )));
                }
                let mut canon_items = Vec::with_capacity(arr.len());
                for item in arr {
                    let (sql_v, canon_v) = bind_scalar_operand(col, item)?;
                    params.push(sql_v);
                    canon_items.push(canon_v);
                }
                caller_filter_shapes.push((col, CompiledFilterShape::In(arr.len())));
                canonical_filters.push(json!({ "dimension": cname, "op": "in", "operand": canon_items }));
            }
            FilterOp::IsNull => {
                let is_null = match &f.operand {
                    None => true,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(UaError::invalid(format!(
                            "filter op 'is_null' on '{cname}' accepts an optional boolean operand"
                        )));
                    }
                };
                caller_filter_shapes.push((
                    col,
                    if is_null { CompiledFilterShape::IsNull } else { CompiledFilterShape::IsNotNull },
                ));
                canonical_filters.push(json!({ "dimension": cname, "op": "is_null", "operand": is_null }));
            }
        }
    }

    if let Some(lim) = grouped_limit {
        params.push(SqlValue::Integer((lim + 1) as i64));
    }

    let scope_canon = match spec.dataset {
        DatasetId::ToolCalls => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
            "caller": if scope.unrestricted { Value::Null } else { json!(scope.own_caller) },
        }),
        DatasetId::CostEvents => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
            "principal_kind": if scope.cost_operator { Value::Null } else { json!(scope.own_principal.as_ref().map(|(k, _)| k.as_str())) },
            "principal_id": if scope.cost_operator { Value::Null } else { json!(scope.own_principal.as_ref().map(|(_, id)| id.as_str())) },
        }),
        DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals => json!({
            "org_id": scope.org_id,
            "scope_mode": scope_mode,
        }),
    };
    let params_canon = json!({
        "metric": row.name,
        "semantic_model": row.semantic_model,
        "semantic_model_version": row.semantic_model_version,
        "dimensions": selected_dims.iter().map(|c| c.sql_name()).collect::<Vec<_>>(),
        "time_grain": req.time_grain.map(TimeGrain::as_str),
        "filters": canonical_filters,
        "since": since,
        "as_of": as_of,
        "limit": grouped_limit,
        "watermark": canonical_watermark,
        "scope": scope_canon,
    });
    let params_digest = canonical_sha256(&params_canon);
    let stale = row.is_stale_at(now);

    let plan = CustomMetricSqlPlan {
        dataset: spec.dataset,
        measure: measure_plan,
        selected_dims,
        time_grain: req.time_grain,
        default_time_dimension: spec.default_time_dimension,
        base_filter_shapes,
        has_since: since.is_some(),
        watermark_col,
        caller_filter_shapes,
        has_limit: grouped_limit.is_some(),
    };

    Ok(CompiledCustomQuery {
        plan,
        params,
        as_of,
        scope_mode,
        params_canonical: params_canon,
        params_digest,
        watermark: req.watermark.clone(),
        grouped_limit,
        stale,
    })
}

/// Compile a built-in OR org-governed metric into a deterministic
/// [`CompiledOrgMetric`] without executing it (`#3158` Slice 3a).
pub fn compile_metric_for_org(
    conn: &Connection,
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<CompiledOrgMetric> {
    if find_builtin_optional(&req.metric).is_some() {
        let compiled = compile_metric(req, scope, now)?;
        return Ok(CompiledOrgMetric {
            summary: compiled.summary.into(),
            as_of: compiled.as_of,
            scope_mode: compiled.scope_mode,
            compiled_sql: compiled.compiled_sql,
            compiled_sql_sha256: compiled.compiled_sql_sha256,
            params_canonical: compiled.params_canonical,
            params_digest: compiled.params_digest,
            watermark: compiled.watermark,
            stale: false,
            plan: OrgSqlPlan::Builtin(compiled.plan),
            params: compiled.params,
            grouped_limit: compiled.grouped_limit,
        });
    }
    let Some(row) =
        resolve_org_definition(conn, &scope.org_id, &req.metric, req.semantic_model_version.as_deref())?
    else {
        return Err(UaError::not_found(format!("unknown metric '{}'", req.metric)));
    };
    let spec = row.validated_spec()?;
    let compiled = compile_custom_query(&row, &spec, req, scope, now)?;
    let compiled_sql = render_custom_metric_sql(&compiled.plan);
    let compiled_sql_sha256 = hex::encode(Sha256::digest(compiled_sql.as_bytes()));
    let summary = ResolvedMetricSummary {
        name: row.name,
        metric_type: row.metric_type,
        dataset: spec.dataset,
        description: row.description,
        owner: row.owner,
        semantic_model: row.semantic_model,
        semantic_model_version: row.semantic_model_version,
        computation_sha256: format!("sha256:{}", row.computation_sha256),
        dimensions: spec.dimensions.iter().map(|c| c.sql_name().to_string()).collect(),
        default_time_dimension: spec.default_time_dimension.sql_name().to_string(),
        allowed_grains: spec.allowed_grains,
        point_in_time: spec.dataset.point_in_time(),
        stale_after_days: row.stale_after_days,
        stale_after: row.stale_after,
        published_at: row.published_at,
        lifecycle: row.lifecycle,
    };
    Ok(CompiledOrgMetric {
        summary,
        as_of: compiled.as_of,
        scope_mode: compiled.scope_mode,
        compiled_sql,
        compiled_sql_sha256,
        params_canonical: compiled.params_canonical,
        params_digest: compiled.params_digest,
        watermark: compiled.watermark,
        stale: compiled.stale,
        plan: OrgSqlPlan::Custom(compiled.plan),
        params: compiled.params,
        grouped_limit: compiled.grouped_limit,
    })
}

/// Execute a pre-compiled deterministic [`CompiledOrgMetric`] on `conn` (`#3158` Slice 3a).
pub fn run_compiled_metric_for_org(
    conn: &Connection,
    compiled: CompiledOrgMetric,
) -> UaResult<ExecutedOrgMetric> {
    let (rows, truncated) = match &compiled.plan {
        OrgSqlPlan::Builtin(plan) => {
            run_builtin_sql_plan(conn, plan, &compiled.params, compiled.grouped_limit)?
        }
        OrgSqlPlan::Custom(plan) => {
            let (_sql, rows, truncated) =
                run_custom_metric_plan(conn, plan, &compiled.params, compiled.grouped_limit)?;
            (rows, truncated)
        }
    };
    let result_digest = canonical_sha256(&Value::Array(rows.clone()));
    Ok(ExecutedOrgMetric { compiled, rows, truncated, result_digest })
}

/// Compile a built-in OR org-governed metric without executing it (`metric_query(explain=true)`).
pub fn explain_metric_for_org(
    conn: &Connection,
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<Value> {
    if find_builtin_optional(&req.metric).is_some() {
        return explain_metric(req, scope, now);
    }
    let Some(row) =
        resolve_org_definition(conn, &scope.org_id, &req.metric, req.semantic_model_version.as_deref())?
    else {
        return Err(UaError::not_found(format!("unknown metric '{}'", req.metric)));
    };
    let spec = row.validated_spec()?;
    let compiled = compile_custom_query(&row, &spec, req, scope, now)?;
    let sql = render_custom_metric_sql(&compiled.plan);
    Ok(json!({
        "metric": row.name,
        "semantic_model": row.semantic_model,
        "semantic_model_version": row.semantic_model_version,
        "as_of": compiled.as_of,
        "scope_mode": compiled.scope_mode,
        "compiled_sql": sql,
        "bound_param_count": compiled.params.len(),
        "params_digest": compiled.params_digest,
        "lifecycle": row.lifecycle,
        "stale": compiled.stale,
    }))
}

fn run_custom_metric_plan(
    conn: &Connection,
    plan: &CustomMetricSqlPlan,
    params: &[SqlValue],
    grouped_limit: Option<usize>,
) -> UaResult<(String, Vec<Value>, bool)> {
    let sql = render_custom_metric_sql(plan);
    let mut stmt = conn.prepare(&sql)?;
    let has_bucket = plan.time_grain.is_some();
    let dim_offset = usize::from(has_bucket);
    let measure_offset = dim_offset + plan.selected_dims.len();
    let is_ratio = matches!(plan.measure, CustomMeasurePlan::Ratio { .. });

    let mut rows: Vec<Value> = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |r| {
            let mut dims = Map::new();
            if has_bucket {
                dims.insert("time_bucket".into(), value_ref_to_json(r.get_ref(0)?));
            }
            for (i, col) in plan.selected_dims.iter().enumerate() {
                dims.insert(col.sql_name().into(), value_ref_to_json(r.get_ref(dim_offset + i)?));
            }
            let mut item = Map::new();
            item.insert("dimensions".into(), Value::Object(dims));
            if is_ratio {
                item.insert("numerator".into(), value_ref_to_json(r.get_ref(measure_offset)?));
                item.insert("denominator".into(), value_ref_to_json(r.get_ref(measure_offset + 1)?));
                item.insert("value".into(), value_ref_to_json(r.get_ref(measure_offset + 2)?));
            } else {
                item.insert("value".into(), value_ref_to_json(r.get_ref(measure_offset)?));
            }
            Ok(Value::Object(item))
        })?
        .collect::<Result<_, _>>()?;

    let truncated = match grouped_limit {
        Some(lim) if rows.len() > lim => {
            rows.truncate(lim);
            true
        }
        _ => false,
    };
    Ok((sql, rows, truncated))
}

/// Compile and execute a built-in OR org-governed metric inside a single read connection.
pub fn execute_metric_for_org(
    conn: &Connection,
    req: &MetricQueryRequest,
    scope: &MetricScope,
    now: Timestamp,
) -> UaResult<Value> {
    if find_builtin_optional(&req.metric).is_some() {
        return execute_metric(conn, req, scope, now);
    }
    let Some(row) =
        resolve_org_definition(conn, &scope.org_id, &req.metric, req.semantic_model_version.as_deref())?
    else {
        return Err(UaError::not_found(format!("unknown metric '{}'", req.metric)));
    };
    let spec = row.validated_spec()?;
    let compiled = compile_custom_query(&row, &spec, req, scope, now)?;
    let (sql, rows, truncated) =
        run_custom_metric_plan(conn, &compiled.plan, &compiled.params, compiled.grouped_limit)?;
    let result_digest = canonical_sha256(&Value::Array(rows.clone()));
    Ok(json!({
        "metric": row.name,
        "semantic_model": row.semantic_model,
        "semantic_model_version": row.semantic_model_version,
        "as_of": compiled.as_of,
        "scope_mode": compiled.scope_mode,
        "compiled_sql": sql,
        "params_digest": compiled.params_digest,
        "result_digest": result_digest,
        "rows": rows,
        "truncated": truncated,
        "stale": compiled.stale,
        "lifecycle": row.lifecycle,
    }))
}

// ── Deterministic YAML 1.2 block renderer (matches ua-graph/interchange.rs) ─

fn render_yaml(v: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(&mut out, v, 0);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn is_plain_yaml_key(k: &str) -> bool {
    !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn write_yaml_value(out: &mut String, v: &Value, indent: usize) {
    match v {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            let _ = writeln!(out, "{b}");
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{n}");
        }
        Value::String(s) => {
            let _ = writeln!(out, "{}", serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()));
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in items {
                write_indent(out, indent);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        let mut iter = map.iter();
                        if let Some((k, val)) = iter.next() {
                            write_yaml_kv(out, k, val, indent + 2, false);
                        }
                        for (k, val) in iter {
                            write_yaml_kv(out, k, val, indent + 2, true);
                        }
                    }
                    Value::Array(sub) if !sub.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(out, item, indent + 2);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(out, item, indent + 2);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (k, val) in map {
                write_yaml_kv(out, k, val, indent, true);
            }
        }
    }
}

fn write_yaml_kv(out: &mut String, key: &str, val: &Value, indent: usize, lead_indent: bool) {
    if lead_indent {
        write_indent(out, indent);
    }
    if is_plain_yaml_key(key) {
        out.push_str(key);
    } else {
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()));
    }
    match val {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(out, val, indent + 2);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(out, val, indent + 2);
        }
        _ => {
            out.push_str(": ");
            write_yaml_value(out, val, indent + 2);
        }
    }
}
