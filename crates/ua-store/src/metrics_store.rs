//! Tenant-scoped storage and immutable version lifecycle for organization-governed
//! declarative metric definitions (`docs/metrics.md` §3–8, `docs/attested-computations.md` §7,
//! task `#3123` Slice 3).
//!
//! All SQL over `metric_definitions` lives here (`tests/it/sql_guard.rs`). Every
//! query scopes strictly to `org_id = ?1` and keys only on immutable identifiers
//! (`id`, `name`, `version_num`, `semantic_model_version`, `lifecycle`) — never
//! on principal labels (`tests/it/label_key_guard.rs`).

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{UaError, UaResult};

use crate::ledger::{self, EventInput};
use crate::metrics::{
    COST_SEMANTIC_MODEL, ColumnId, DEFAULT_STALE_AFTER_DAYS, DatasetId, FilterOp, OSSIE_ADAPTER,
    OSSIE_VERSION, SEMANTIC_MODEL, TimeGrain, is_builtin_metric_name,
};
use crate::{Procedure, SchemaPart, WriteTx};

/// Ledger channel appended when a verified human `OrgAdmin` publishes a
/// `metric_definitions` draft (`docs/attested-computations.md` §7.3).
pub const DEFINITION_PUBLISHED_CHANNEL: &str = "agent.computation.definition_published";

/// Ledger channel appended when a verified human `OrgAdmin` retires a
/// published `metric_definitions` revision.
pub const DEFINITION_RETIRED_CHANNEL: &str = "agent.computation.definition_retired";

/// Maximum byte length of a stored canonical `definition_json`.
const MAX_DEFINITION_JSON_BYTES: usize = 16_384;
/// Maximum byte length of `description`.
const MAX_DESCRIPTION_BYTES: usize = 2_000;
/// Maximum number of base filters on a custom metric definition.
const MAX_BASE_FILTERS: usize = 16;
/// Maximum number of operands in an `in` base filter.
const MAX_BASE_IN_OPERANDS: usize = 100;

/// `metrics.v1`: tenant-scoped `metric_definitions` table with append-only
/// immutability triggers (`published` versions are frozen; only
/// `published -> superseded | retired` transitions are allowed; rows are never
/// deleted).
pub const METRICS_SCHEMA: SchemaPart = SchemaPart {
    name: "metrics.v1",
    sql: "
CREATE TABLE IF NOT EXISTS metric_definitions (
    id                     TEXT PRIMARY KEY,
    org_id                 TEXT NOT NULL REFERENCES orgs(id),
    semantic_model         TEXT NOT NULL CHECK (length(semantic_model) BETWEEN 1 AND 64),
    name                   TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    version_num            INTEGER NOT NULL CHECK (version_num >= 1),
    semantic_model_version TEXT NOT NULL,
    computation_sha256     TEXT NOT NULL
                           CHECK (length(computation_sha256) = 64 AND computation_sha256 NOT GLOB '*[^0-9a-f]*'),
    dataset                TEXT NOT NULL
                           CHECK (dataset IN ('tasks','tool_calls','delegations','approvals','cost_events')),
    metric_type            TEXT NOT NULL CHECK (metric_type IN ('simple','ratio')),
    definition_json        TEXT NOT NULL
                           CHECK (json_valid(definition_json) AND length(definition_json) <= 16384),
    description            TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    owner                  TEXT NOT NULL CHECK (length(owner) BETWEEN 1 AND 128),
    lifecycle              TEXT NOT NULL DEFAULT 'draft'
                           CHECK (lifecycle IN ('draft','published','superseded','retired')),
    stale_after_days       INTEGER NOT NULL DEFAULT 90 CHECK (stale_after_days BETWEEN 1 AND 3650),
    stale_after            TEXT,
    previous_version_id    TEXT REFERENCES metric_definitions(id),
    proposed_by            TEXT NOT NULL,
    proposed_by_kind       TEXT NOT NULL CHECK (proposed_by_kind IN ('agent','user','node','system')),
    proposed_by_id         TEXT,
    published_by           TEXT,
    published_by_kind      TEXT CHECK (published_by_kind IS NULL OR published_by_kind IN ('user','agent','node','system')),
    published_by_id        TEXT,
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL,
    published_at           TEXT,
    UNIQUE (org_id, name, version_num),
    UNIQUE (org_id, name, semantic_model_version),
    CHECK ((lifecycle = 'draft') = (published_at IS NULL)),
    CHECK (published_at IS NULL OR (published_by IS NOT NULL AND published_by_kind IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_metric_defs_org_name_published
    ON metric_definitions (org_id, name) WHERE lifecycle = 'published';
CREATE INDEX IF NOT EXISTS idx_metric_defs_org_lifecycle
    ON metric_definitions (org_id, lifecycle, name);

CREATE TRIGGER IF NOT EXISTS metric_definitions_same_org_prev
BEFORE INSERT ON metric_definitions
WHEN NEW.previous_version_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM metric_definitions p
    WHERE p.id = NEW.previous_version_id AND p.org_id = NEW.org_id AND p.name = NEW.name
)
BEGIN
    SELECT RAISE(ABORT, 'previous_version_id must belong to the same organization and metric');
END;

CREATE TRIGGER IF NOT EXISTS metric_definitions_no_delete
BEFORE DELETE ON metric_definitions
BEGIN
    SELECT RAISE(ABORT, 'metric_definitions rows are immutable and cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS metric_definitions_published_frozen
BEFORE UPDATE ON metric_definitions
WHEN OLD.lifecycle != 'draft'
  AND NOT (
      OLD.lifecycle = 'published'
      AND NEW.lifecycle IN ('superseded', 'retired')
      AND OLD.id IS NEW.id
      AND OLD.org_id IS NEW.org_id
      AND OLD.semantic_model IS NEW.semantic_model
      AND OLD.name IS NEW.name
      AND OLD.version_num IS NEW.version_num
      AND OLD.semantic_model_version IS NEW.semantic_model_version
      AND OLD.computation_sha256 IS NEW.computation_sha256
      AND OLD.dataset IS NEW.dataset
      AND OLD.metric_type IS NEW.metric_type
      AND OLD.definition_json IS NEW.definition_json
      AND OLD.description IS NEW.description
      AND OLD.owner IS NEW.owner
      AND OLD.stale_after_days IS NEW.stale_after_days
      AND OLD.stale_after IS NEW.stale_after
      AND OLD.previous_version_id IS NEW.previous_version_id
      AND OLD.proposed_by IS NEW.proposed_by
      AND OLD.proposed_by_kind IS NEW.proposed_by_kind
      AND OLD.proposed_by_id IS NEW.proposed_by_id
      AND OLD.published_by IS NEW.published_by
      AND OLD.published_by_kind IS NEW.published_by_kind
      AND OLD.published_by_id IS NEW.published_by_id
      AND OLD.created_at IS NEW.created_at
      AND OLD.published_at IS NEW.published_at
  )
BEGIN
    SELECT RAISE(ABORT, 'published metric_definitions rows are immutable; only published -> superseded|retired transitions are allowed');
END;
",
};

/// `organization.v1.metrics`: generated org-existence, org-immutability, and
/// no-move triggers on `metric_definitions`.
pub const METRICS_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.metrics", &["metric_definitions"]);

/// Closed set of allowed aggregation functions on custom metric definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomAgg {
    Count,
    CountDistinct,
    Sum,
    Avg,
    Min,
    Max,
}

impl CustomAgg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::CountDistinct => "count_distinct",
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Min => "min",
            Self::Max => "max",
        }
    }
}

/// Closed set of named built-in expression transforms allowed in custom
/// definitions (never raw SQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedExpr {
    #[serde(rename = "nonneg_days_between(created_at, completed_at)")]
    NonnegDaysBetweenCreatedCompleted,
    #[serde(rename = "effective_api_cost_microusd")]
    EffectiveApiCostMicrousd,
}

impl NamedExpr {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonnegDaysBetweenCreatedCompleted => "nonneg_days_between(created_at, completed_at)",
            Self::EffectiveApiCostMicrousd => "effective_api_cost_microusd",
        }
    }
}

/// One structured filter predicate embedded in a custom metric definition or
/// measure filter (never raw SQL; operands strictly bound as SQLite `?` params).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseFilterSpec {
    pub column: String,
    pub op: FilterOp,
    #[serde(default)]
    pub operand: Option<Value>,
}

/// One structured simple aggregation measure (optionally filtered by a single
/// structured predicate, e.g. for ratio numerators/denominators).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleMeasureSpec {
    pub agg: CustomAgg,
    #[serde(default)]
    pub column: Option<String>,
    #[serde(default)]
    pub expr: Option<NamedExpr>,
    #[serde(default)]
    pub filter: Option<BaseFilterSpec>,
}

/// Structured measure AST for custom metric definitions (`simple` or `ratio`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CustomMeasureSpec {
    Ratio { numerator: SimpleMeasureSpec, denominator: SimpleMeasureSpec },
    Simple(SimpleMeasureSpec),
}

impl CustomMeasureSpec {
    pub const fn metric_type(&self) -> &'static str {
        match self {
            Self::Simple(_) => "simple",
            Self::Ratio { .. } => "ratio",
        }
    }

    pub const fn is_ratio(&self) -> bool {
        matches!(self, Self::Ratio { .. })
    }
}

/// Canonical validated structured AST stored in `metric_definitions.definition_json`.
/// Never contains raw SQL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomMetricSpec {
    pub dataset: String,
    pub measure: CustomMeasureSpec,
    pub dimensions: Vec<String>,
    pub default_time_dimension: String,
    #[serde(default = "default_grains")]
    pub allowed_grains: Vec<TimeGrain>,
    #[serde(default)]
    pub base_filters: Vec<BaseFilterSpec>,
}

fn default_grains() -> Vec<TimeGrain> {
    vec![TimeGrain::Hour, TimeGrain::Day, TimeGrain::Week, TimeGrain::Month]
}

/// Validated, parsed representation of a [`CustomMetricSpec`] using closed
/// catalog enums (`DatasetId`, `ColumnId`).
#[derive(Debug, Clone)]
pub struct ValidatedCustomSpec {
    pub dataset: DatasetId,
    pub measure: ValidatedMeasure,
    pub dimensions: Vec<ColumnId>,
    pub default_time_dimension: ColumnId,
    pub allowed_grains: Vec<TimeGrain>,
    pub base_filters: Vec<ValidatedFilter>,
    pub canonical_json: String,
    pub computation_sha256: String,
}

#[derive(Debug, Clone)]
pub enum ValidatedFilter {
    EqText(ColumnId, String),
    EqInt(ColumnId, i64),
    GteText(ColumnId, String),
    GteInt(ColumnId, i64),
    LtText(ColumnId, String),
    LtInt(ColumnId, i64),
    InText(ColumnId, Vec<String>),
    InInt(ColumnId, Vec<i64>),
    IsNull(ColumnId),
    IsNotNull(ColumnId),
}

impl ValidatedFilter {
    pub fn column(&self) -> ColumnId {
        match *self {
            Self::EqText(c, _)
            | Self::EqInt(c, _)
            | Self::GteText(c, _)
            | Self::GteInt(c, _)
            | Self::LtText(c, _)
            | Self::LtInt(c, _)
            | Self::InText(c, _)
            | Self::InInt(c, _)
            | Self::IsNull(c)
            | Self::IsNotNull(c) => c,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedSimpleMeasure {
    pub agg: CustomAgg,
    pub column: Option<ColumnId>,
    pub expr: Option<NamedExpr>,
    pub filter: Option<ValidatedFilter>,
}

#[derive(Debug, Clone)]
pub enum ValidatedMeasure {
    Simple(ValidatedSimpleMeasure),
    Ratio { numerator: ValidatedSimpleMeasure, denominator: ValidatedSimpleMeasure },
}

impl ValidatedMeasure {
    pub const fn metric_type(&self) -> &'static str {
        match self {
            Self::Simple(_) => "simple",
            Self::Ratio { .. } => "ratio",
        }
    }

    pub const fn is_ratio(&self) -> bool {
        matches!(self, Self::Ratio { .. })
    }
}

/// One row from `metric_definitions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricDefinitionRow {
    pub id: String,
    pub org_id: String,
    pub semantic_model: String,
    pub name: String,
    pub version_num: i64,
    pub semantic_model_version: String,
    pub computation_sha256: String,
    pub dataset: String,
    pub metric_type: String,
    pub definition_json: String,
    pub description: String,
    pub owner: String,
    pub lifecycle: String,
    pub stale_after_days: u32,
    pub stale_after: Option<String>,
    pub previous_version_id: Option<String>,
    pub proposed_by: String,
    pub proposed_by_kind: String,
    pub proposed_by_id: Option<String>,
    pub published_by: Option<String>,
    pub published_by_kind: Option<String>,
    pub published_by_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub published_at: Option<String>,
}

impl MetricDefinitionRow {
    /// Whether this definition is stale at `now` (`stale_after` if explicitly
    /// set, else `published_at + stale_after_days`). Draft definitions return
    /// `false` (they are never executable).
    pub fn is_stale_at(&self, now: Timestamp) -> bool {
        if let Some(ts) = self.stale_after.as_deref().and_then(parse_ts) {
            return now >= ts;
        }
        if let Some(pub_ts) = self.published_at.as_deref().and_then(parse_ts) {
            let secs = i64::from(self.stale_after_days) * 86_400;
            if let Ok(deadline) = pub_ts.checked_add(jiff::SignedDuration::from_secs(secs)) {
                return now >= deadline;
            }
        }
        false
    }

    /// Re-validate and parse the stored `definition_json` AST.
    pub fn validated_spec(&self) -> UaResult<ValidatedCustomSpec> {
        let spec: CustomMetricSpec = serde_json::from_str(&self.definition_json).map_err(|e| {
            UaError::internal(format!("stored metric definition '{}' has invalid AST: {e}", self.name))
        })?;
        validate_custom_spec(&spec)
    }
}

/// Validate a snake_case identifier for a custom metric name or semantic model.
pub fn validate_identifier(kind: &str, raw: &str) -> UaResult<String> {
    let s = raw.trim();
    if s.len() < 2 || s.len() > 64 {
        return Err(UaError::invalid(format!("{kind} must be 2..=64 ASCII characters, got '{s}'")));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(UaError::invalid(format!("{kind} must start with a lowercase ASCII letter, got '{s}'")));
    }
    if !bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_') {
        return Err(UaError::invalid(format!(
            "{kind} may contain only lowercase ASCII letters, digits, and '_', got '{s}'"
        )));
    }
    if let Some(v) = crate::evidence_bundle::egress::find_forbidden_in_text(s) {
        return Err(UaError::invalid_code(
            "invalid_identifier",
            format!(
                "{kind} '{s}' matches an evidence-egress credential/token shape ({}) and would cause \
                 computation receipts to be redacted on export; choose a different identifier",
                v.class
            ),
        ));
    }
    Ok(s.to_string())
}

fn validate_filter(ds: DatasetId, f: &BaseFilterSpec) -> UaResult<ValidatedFilter> {
    let col = ColumnId::parse_for_dataset(ds, &f.column).ok_or_else(|| {
        UaError::invalid(format!("filter column '{}' is not in dataset '{}' catalog", f.column, ds.as_str()))
    })?;
    if !col.is_filterable_in_definition() {
        return Err(UaError::invalid(format!(
            "internal column '{}' cannot be referenced in metric filters",
            col.sql_name()
        )));
    }
    match f.op {
        FilterOp::IsNull => {
            let is_null = match &f.operand {
                None => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(UaError::invalid(format!(
                        "filter op 'is_null' on '{}' accepts an optional boolean operand",
                        col.sql_name()
                    )));
                }
            };
            Ok(if is_null { ValidatedFilter::IsNull(col) } else { ValidatedFilter::IsNotNull(col) })
        }
        FilterOp::Eq | FilterOp::Gte | FilterOp::Lt => {
            let val = f.operand.as_ref().ok_or_else(|| {
                UaError::invalid(format!(
                    "filter op '{}' on '{}' requires an operand",
                    f.op.as_str(),
                    col.sql_name()
                ))
            })?;
            if col.is_int() {
                let n = val.as_i64().ok_or_else(|| {
                    UaError::invalid(format!(
                        "filter on integer column '{}' requires an integer",
                        col.sql_name()
                    ))
                })?;
                Ok(match f.op {
                    FilterOp::Eq => ValidatedFilter::EqInt(col, n),
                    FilterOp::Gte => ValidatedFilter::GteInt(col, n),
                    FilterOp::Lt => ValidatedFilter::LtInt(col, n),
                    _ => unreachable!(),
                })
            } else if col.is_time() {
                let s = val.as_str().ok_or_else(|| {
                    UaError::invalid(format!(
                        "filter on time column '{}' requires an RFC 3339 string",
                        col.sql_name()
                    ))
                })?;
                let ts = parse_ts(s).ok_or_else(|| {
                    UaError::invalid(format!(
                        "filter on time column '{}' requires valid RFC 3339 timestamp, got '{s}'",
                        col.sql_name()
                    ))
                })?;
                let canon = format_ts(ts);
                Ok(match f.op {
                    FilterOp::Eq => ValidatedFilter::EqText(col, canon),
                    FilterOp::Gte => ValidatedFilter::GteText(col, canon),
                    FilterOp::Lt => ValidatedFilter::LtText(col, canon),
                    _ => unreachable!(),
                })
            } else {
                let s = match val {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => {
                        return Err(UaError::invalid(format!(
                            "filter on column '{}' requires a scalar operand",
                            col.sql_name()
                        )));
                    }
                };
                Ok(match f.op {
                    FilterOp::Eq => ValidatedFilter::EqText(col, s),
                    FilterOp::Gte => ValidatedFilter::GteText(col, s),
                    FilterOp::Lt => ValidatedFilter::LtText(col, s),
                    _ => unreachable!(),
                })
            }
        }
        FilterOp::In => {
            let arr = f.operand.as_ref().and_then(Value::as_array).ok_or_else(|| {
                UaError::invalid(format!("filter op 'in' on '{}' requires an array operand", col.sql_name()))
            })?;
            if arr.is_empty() || arr.len() > MAX_BASE_IN_OPERANDS {
                return Err(UaError::invalid(format!(
                    "filter op 'in' on '{}' requires 1..={MAX_BASE_IN_OPERANDS} elements",
                    col.sql_name()
                )));
            }
            if col.is_int() {
                let mut out = Vec::with_capacity(arr.len());
                for v in arr {
                    out.push(v.as_i64().ok_or_else(|| {
                        UaError::invalid(format!(
                            "filter 'in' on integer column '{}' requires integer elements",
                            col.sql_name()
                        ))
                    })?);
                }
                Ok(ValidatedFilter::InInt(col, out))
            } else {
                let mut out = Vec::with_capacity(arr.len());
                for v in arr {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => {
                            return Err(UaError::invalid(format!(
                                "filter 'in' on column '{}' requires scalar elements",
                                col.sql_name()
                            )));
                        }
                    };
                    out.push(s);
                }
                Ok(ValidatedFilter::InText(col, out))
            }
        }
    }
}

fn validate_simple_measure(ds: DatasetId, m: &SimpleMeasureSpec) -> UaResult<ValidatedSimpleMeasure> {
    let filter = m.filter.as_ref().map(|f| validate_filter(ds, f)).transpose()?;
    if m.column.is_some() && m.expr.is_some() {
        return Err(UaError::invalid("measure cannot specify both 'column' and 'expr'"));
    }
    if let Some(expr) = m.expr {
        match expr {
            NamedExpr::NonnegDaysBetweenCreatedCompleted => {
                if ds != DatasetId::Tasks {
                    return Err(UaError::invalid(
                        "expr 'nonneg_days_between(created_at, completed_at)' is only valid on dataset 'tasks'",
                    ));
                }
                if !matches!(m.agg, CustomAgg::Avg | CustomAgg::Min | CustomAgg::Max | CustomAgg::Sum) {
                    return Err(UaError::invalid(
                        "expr 'nonneg_days_between(created_at, completed_at)' requires agg avg|sum|min|max",
                    ));
                }
            }
            NamedExpr::EffectiveApiCostMicrousd => {
                if ds != DatasetId::CostEvents {
                    return Err(UaError::invalid(
                        "expr 'effective_api_cost_microusd' is only valid on dataset 'cost_events'",
                    ));
                }
                if m.agg != CustomAgg::Sum {
                    return Err(UaError::invalid("expr 'effective_api_cost_microusd' requires agg 'sum'"));
                }
                if filter.is_some() {
                    return Err(UaError::invalid(
                        "expr 'effective_api_cost_microusd' does not accept an inner measure filter; use base_filters instead",
                    ));
                }
            }
        }
        return Ok(ValidatedSimpleMeasure { agg: m.agg, column: None, expr: Some(expr), filter });
    }

    match m.agg {
        CustomAgg::Count => {
            if m.column.is_some() {
                return Err(UaError::invalid(
                    "agg 'count' takes no column (use 'count_distinct' with a column)",
                ));
            }
            Ok(ValidatedSimpleMeasure { agg: m.agg, column: None, expr: None, filter })
        }
        CustomAgg::Sum | CustomAgg::Avg => {
            let cname = m.column.as_deref().ok_or_else(|| {
                UaError::invalid(format!("agg '{}' requires a numeric catalog column", m.agg.as_str()))
            })?;
            let col = ColumnId::parse_for_dataset(ds, cname).ok_or_else(|| {
                UaError::invalid(format!("column '{cname}' is not in dataset '{}' catalog", ds.as_str()))
            })?;
            if !col.is_numeric_aggregatable() {
                return Err(UaError::invalid(format!(
                    "agg '{}' requires a numeric non-internal column; '{}' is not numeric",
                    m.agg.as_str(),
                    col.sql_name()
                )));
            }
            Ok(ValidatedSimpleMeasure { agg: m.agg, column: Some(col), expr: None, filter })
        }
        CustomAgg::CountDistinct | CustomAgg::Min | CustomAgg::Max => {
            let cname = m.column.as_deref().ok_or_else(|| {
                UaError::invalid(format!("agg '{}' requires a catalog column", m.agg.as_str()))
            })?;
            let col = ColumnId::parse_for_dataset(ds, cname).ok_or_else(|| {
                UaError::invalid(format!("column '{cname}' is not in dataset '{}' catalog", ds.as_str()))
            })?;
            if !col.is_filterable_in_definition() {
                return Err(UaError::invalid(format!(
                    "internal column '{}' cannot be aggregated",
                    col.sql_name()
                )));
            }
            Ok(ValidatedSimpleMeasure { agg: m.agg, column: Some(col), expr: None, filter })
        }
    }
}

/// Validate a [`CustomMetricSpec`] against the closed hub dataset/column catalog
/// and compute its deterministic canonical JSON and bare 64-hex `computation_sha256`.
pub fn validate_custom_spec(spec: &CustomMetricSpec) -> UaResult<ValidatedCustomSpec> {
    let ds = DatasetId::parse(&spec.dataset).ok_or_else(|| {
        UaError::invalid(format!(
            "unknown dataset '{}'; expected one of: tasks, tool_calls, delegations, approvals, cost_events",
            spec.dataset
        ))
    })?;
    let measure = match &spec.measure {
        CustomMeasureSpec::Simple(s) => ValidatedMeasure::Simple(validate_simple_measure(ds, s)?),
        CustomMeasureSpec::Ratio { numerator, denominator } => ValidatedMeasure::Ratio {
            numerator: validate_simple_measure(ds, numerator)?,
            denominator: validate_simple_measure(ds, denominator)?,
        },
    };
    let mut dimensions = Vec::with_capacity(spec.dimensions.len());
    for raw in &spec.dimensions {
        let col = ColumnId::parse_for_dataset(ds, raw).ok_or_else(|| {
            UaError::invalid(format!("dimension '{raw}' is not in dataset '{}' catalog", ds.as_str()))
        })?;
        if !col.is_dimension_field() {
            return Err(UaError::invalid(format!(
                "column '{}' cannot be exposed as a metric dimension",
                col.sql_name()
            )));
        }
        if !dimensions.contains(&col) {
            dimensions.push(col);
        }
    }
    let default_time_dimension =
        ColumnId::parse_for_dataset(ds, &spec.default_time_dimension).ok_or_else(|| {
            UaError::invalid(format!(
                "default_time_dimension '{}' is not in dataset '{}' catalog",
                spec.default_time_dimension,
                ds.as_str()
            ))
        })?;
    if !default_time_dimension.is_time() {
        return Err(UaError::invalid(format!(
            "default_time_dimension '{}' must be a timestamp column",
            default_time_dimension.sql_name()
        )));
    }
    if !dimensions.contains(&default_time_dimension) {
        return Err(UaError::invalid(format!(
            "default_time_dimension '{}' must appear in dimensions",
            default_time_dimension.sql_name()
        )));
    }
    if spec.allowed_grains.is_empty() {
        return Err(UaError::invalid("allowed_grains must contain at least one grain"));
    }
    let mut allowed_grains = Vec::with_capacity(spec.allowed_grains.len());
    for g in &spec.allowed_grains {
        if !allowed_grains.contains(g) {
            allowed_grains.push(*g);
        }
    }
    if spec.base_filters.len() > MAX_BASE_FILTERS {
        return Err(UaError::invalid(format!(
            "at most {MAX_BASE_FILTERS} base_filters are allowed on a metric definition"
        )));
    }
    let mut base_filters = Vec::with_capacity(spec.base_filters.len());
    for bf in &spec.base_filters {
        base_filters.push(validate_filter(ds, bf)?);
    }

    // Build canonical normalized spec JSON for stable content hashing.
    let normalized = CustomMetricSpec {
        dataset: ds.as_str().to_string(),
        measure: spec.measure.clone(),
        dimensions: dimensions.iter().map(|c| c.sql_name().to_string()).collect(),
        default_time_dimension: default_time_dimension.sql_name().to_string(),
        allowed_grains: allowed_grains.clone(),
        base_filters: spec.base_filters.clone(),
    };
    let val = serde_json::to_value(&normalized)
        .map_err(|e| UaError::internal(format!("serialize metric spec: {e}")))?;
    let canonical_json = ua_core::canonical::to_string(&val);
    if canonical_json.len() > MAX_DEFINITION_JSON_BYTES {
        return Err(UaError::invalid(format!(
            "canonical definition_json exceeds {MAX_DEFINITION_JSON_BYTES} bytes"
        )));
    }
    let computation_sha256 = hex::encode(Sha256::digest(canonical_json.as_bytes()));

    Ok(ValidatedCustomSpec {
        dataset: ds,
        measure,
        dimensions,
        default_time_dimension,
        allowed_grains,
        base_filters,
        canonical_json,
        computation_sha256,
    })
}

/// Deterministic `"sha256:<64-hex>"` version hash for one org metric revision,
/// covering the semantic model, name, version number, canonical AST, owner,
/// description, and stale horizon.
fn compute_semantic_model_version(
    semantic_model: &str,
    name: &str,
    version_num: i64,
    canonical_spec_json: &str,
    owner: &str,
    description: &str,
    stale_after_days: u32,
) -> String {
    let envelope = json!({
        "ossie_version": OSSIE_VERSION,
        "adapter": OSSIE_ADAPTER,
        "semantic_model": semantic_model,
        "metric": name,
        "version_num": version_num,
        "owner": owner,
        "description": description,
        "stale_after_days": stale_after_days,
        "ast": canonical_spec_json,
    });
    let canon = ua_core::canonical::to_string(&envelope);
    format!("sha256:{}", hex::encode(Sha256::digest(canon.as_bytes())))
}

const DEF_COLUMNS: &str = "id, org_id, semantic_model, name, version_num, semantic_model_version, \
    computation_sha256, dataset, metric_type, definition_json, description, owner, lifecycle, \
    stale_after_days, stale_after, previous_version_id, proposed_by, proposed_by_kind, \
    proposed_by_id, published_by, published_by_kind, published_by_id, created_at, updated_at, \
    published_at";

fn row_to_def(r: &Row<'_>) -> rusqlite::Result<MetricDefinitionRow> {
    Ok(MetricDefinitionRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        semantic_model: r.get(2)?,
        name: r.get(3)?,
        version_num: r.get(4)?,
        semantic_model_version: r.get(5)?,
        computation_sha256: r.get(6)?,
        dataset: r.get(7)?,
        metric_type: r.get(8)?,
        definition_json: r.get(9)?,
        description: r.get(10)?,
        owner: r.get(11)?,
        lifecycle: r.get(12)?,
        stale_after_days: r.get(13)?,
        stale_after: r.get(14)?,
        previous_version_id: r.get(15)?,
        proposed_by: r.get(16)?,
        proposed_by_kind: r.get(17)?,
        proposed_by_id: r.get(18)?,
        published_by: r.get(19)?,
        published_by_kind: r.get(20)?,
        published_by_id: r.get(21)?,
        created_at: r.get(22)?,
        updated_at: r.get(23)?,
        published_at: r.get(24)?,
    })
}

/// Parameters for proposing (or importing) a `draft` metric definition.
pub struct ProposeDraftInput<'a> {
    pub org_id: &'a str,
    pub semantic_model: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub owner: &'a str,
    pub stale_after_days: Option<u32>,
    pub stale_after: Option<&'a str>,
    pub spec: &'a CustomMetricSpec,
    pub proposed_by: &'a str,
    pub proposed_by_kind: &'a str,
    pub proposed_by_id: Option<&'a str>,
    pub now: &'a str,
}

/// Create a new `draft` metric definition row in `org_id` (always `lifecycle = 'draft'`,
/// incrementing `version_num` past any prior version of `(org_id, name)`).
/// Refuses built-in metric names and reserved built-in semantic models.
pub fn propose_draft(tx: &mut WriteTx<'_>, input: &ProposeDraftInput<'_>) -> UaResult<MetricDefinitionRow> {
    let name = validate_identifier("metric name", input.name)?;
    if is_builtin_metric_name(&name) {
        return Err(UaError::conflict_code(
            "builtin_metric_shadowed",
            format!("metric '{name}' is a built-in metric and cannot be shadowed"),
        ));
    }
    let semantic_model = validate_identifier("semantic_model", input.semantic_model)?;
    if semantic_model == SEMANTIC_MODEL || semantic_model == COST_SEMANTIC_MODEL {
        return Err(UaError::invalid(format!(
            "semantic_model '{semantic_model}' is reserved for built-in hub metrics"
        )));
    }
    let description = input.description.trim();
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(UaError::invalid(format!("description must be at most {MAX_DESCRIPTION_BYTES} bytes")));
    }
    let owner = input.owner.trim();
    if owner.is_empty() || owner.len() > 128 {
        return Err(UaError::invalid("owner must be 1..=128 characters"));
    }
    let stale_after_days = input.stale_after_days.unwrap_or(DEFAULT_STALE_AFTER_DAYS);
    if !(1..=3650).contains(&stale_after_days) {
        return Err(UaError::invalid("stale_after_days must be 1..=3650"));
    }
    let stale_after = match input.stale_after.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let ts = parse_ts(raw).ok_or_else(|| {
                UaError::invalid(format!(
                    "stale_after must be a valid RFC 3339 timestamp with UTC offset, got '{raw}'"
                ))
            })?;
            Some(format_ts(ts))
        }
        None => None,
    };

    let validated = validate_custom_spec(input.spec)?;

    // Determine next monotonic version_num and link previous_version_id to the
    // currently published version (if any).
    let prev_max: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version_num), 0) FROM metric_definitions WHERE org_id = ?1 AND name = ?2",
        params![input.org_id, &name],
        |r| r.get(0),
    )?;
    let version_num = prev_max + 1;
    let previous_version_id: Option<String> = tx
        .query_row(
            "SELECT id FROM metric_definitions \
             WHERE org_id = ?1 AND name = ?2 AND lifecycle = 'published' LIMIT 1",
            params![input.org_id, &name],
            |r| r.get(0),
        )
        .optional()?;

    let id = ulid::Ulid::generate().to_string();
    let sem_ver = compute_semantic_model_version(
        &semantic_model,
        &name,
        version_num,
        &validated.canonical_json,
        owner,
        description,
        stale_after_days,
    );

    tx.execute(
        "INSERT INTO metric_definitions (
            id, org_id, semantic_model, name, version_num, semantic_model_version,
            computation_sha256, dataset, metric_type, definition_json, description, owner,
            lifecycle, stale_after_days, stale_after, previous_version_id,
            proposed_by, proposed_by_kind, proposed_by_id, created_at, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11, ?12,
            'draft', ?13, ?14, ?15,
            ?16, ?17, ?18, ?19, ?19
        )",
        params![
            &id,
            input.org_id,
            &semantic_model,
            &name,
            version_num,
            &sem_ver,
            &validated.computation_sha256,
            validated.dataset.as_str(),
            validated.measure.metric_type(),
            &validated.canonical_json,
            description,
            owner,
            stale_after_days,
            stale_after.as_deref(),
            previous_version_id.as_deref(),
            input.proposed_by,
            input.proposed_by_kind,
            input.proposed_by_id,
            input.now,
        ],
    )?;

    get_definition_by_id(tx, input.org_id, &id)?
        .ok_or_else(|| UaError::internal(format!("metric definition {id} missing after insert")))
}

/// Promote a `draft` metric definition in `org_id` to `published`, atomically
/// marking any prior `published` version of `(org_id, name)` as `superseded`,
/// and append `agent.computation.definition_published` to `org_id`'s ledger
/// partition (`docs/attested-computations.md` §7.3).
#[allow(clippy::too_many_arguments)]
pub fn publish_draft(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    definition_id: &str,
    stale_after_override: Option<&str>,
    published_by: &str,
    published_by_kind: &str,
    published_by_id: &str,
    now: &str,
) -> UaResult<MetricDefinitionRow> {
    let Some(row) = get_definition_by_id(tx, org_id, definition_id)? else {
        return Err(UaError::not_found(format!("metric definition '{definition_id}' not found")));
    };
    if row.lifecycle != "draft" {
        return Err(UaError::conflict(format!(
            "metric definition '{}' is '{}', not 'draft'",
            row.id, row.lifecycle
        )));
    }
    // Re-validate stored AST fail-closed before promoting to published.
    let _ = row.validated_spec()?;

    let effective_stale_after = match stale_after_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let ts = parse_ts(raw).ok_or_else(|| {
                UaError::invalid(format!(
                    "stale_after must be a valid RFC 3339 timestamp with UTC offset, got '{raw}'"
                ))
            })?;
            Some(format_ts(ts))
        }
        None => match row.stale_after.clone() {
            Some(existing) => Some(existing),
            None => parse_ts(now).and_then(|ts| {
                let dur = jiff::SignedDuration::from_hours(i64::from(row.stale_after_days) * 24);
                ts.checked_add(dur).ok().map(format_ts)
            }),
        },
    };

    // Refuse publishing an older draft after a newer version has already been
    // published (even if that newer version was later superseded or retired) so
    // rollbacks always mint an explicit new revision.
    let max_released: Option<i64> = tx.query_row(
        "SELECT MAX(version_num) FROM metric_definitions \
         WHERE org_id = ?1 AND name = ?2 AND lifecycle IN ('published', 'superseded', 'retired')",
        params![org_id, &row.name],
        |r| r.get(0),
    )?;
    if let Some(max_num) = max_released
        && max_num > row.version_num
    {
        return Err(UaError::conflict_code(
            "older_draft_version",
            format!(
                "cannot publish older draft version {} of '{}' after newer version {} was already published; \
                 propose a new version instead",
                row.version_num, row.name, max_num
            ),
        ));
    }

    // Supersede any currently published version of `(org_id, name)` first so the
    // partial unique index `(org_id, name) WHERE lifecycle = 'published'` holds.
    let prior_published_version: Option<String> = tx
        .query_row(
            "SELECT semantic_model_version FROM metric_definitions \
             WHERE org_id = ?1 AND name = ?2 AND lifecycle = 'published' LIMIT 1",
            params![org_id, &row.name],
            |r| r.get(0),
        )
        .optional()?;
    tx.execute(
        "UPDATE metric_definitions SET lifecycle = 'superseded', updated_at = ?3 \
         WHERE org_id = ?1 AND name = ?2 AND lifecycle = 'published'",
        params![org_id, &row.name, now],
    )?;

    tx.execute(
        "UPDATE metric_definitions \
         SET lifecycle = 'published', \
             stale_after = ?3, \
             published_by = ?4, \
             published_by_kind = ?5, \
             published_by_id = ?6, \
             published_at = ?7, \
             updated_at = ?7 \
         WHERE org_id = ?1 AND id = ?2 AND lifecycle = 'draft'",
        params![
            org_id,
            &row.id,
            effective_stale_after.as_deref(),
            published_by,
            published_by_kind,
            published_by_id,
            now,
        ],
    )?;

    let published = get_definition_by_id(tx, org_id, &row.id)?
        .ok_or_else(|| UaError::internal(format!("metric definition {} missing after publish", row.id)))?;

    let mut ev = Map::new();
    ev.insert("org_id".into(), json!(org_id));
    ev.insert("semantic_model".into(), json!(published.semantic_model));
    ev.insert("semantic_model_version".into(), json!(published.semantic_model_version));
    ev.insert("metric".into(), json!(published.name));
    ev.insert("computation_sha256".into(), json!(published.computation_sha256));
    ev.insert("runtime".into(), json!("sqlite"));
    ev.insert("previous_version".into(), json!(prior_published_version));
    ev.insert("stale_after".into(), json!(published.stale_after));
    ev.insert("published_by_kind".into(), json!(published_by_kind));
    ev.insert("published_by_id".into(), json!(published_by_id));
    ev.insert("published_at".into(), json!(now));
    ledger::append(
        tx,
        EventInput::new(org_id, DEFINITION_PUBLISHED_CHANNEL, Value::Object(ev)).by(published_by),
    )?;

    Ok(published)
}

/// Retire a `published` metric definition in `org_id` and append
/// `agent.computation.definition_retired` to `org_id`'s ledger partition.
/// Historical versions remain immutable and queryable by pinned
/// `semantic_model_version`.
#[allow(clippy::too_many_arguments)]
pub fn retire_published(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    definition_id: &str,
    retired_by: &str,
    retired_by_kind: &str,
    retired_by_id: &str,
    now: &str,
) -> UaResult<MetricDefinitionRow> {
    let Some(row) = get_definition_by_id(tx, org_id, definition_id)? else {
        return Err(UaError::not_found(format!("metric definition '{definition_id}' not found")));
    };
    if row.lifecycle != "published" {
        return Err(UaError::conflict(format!(
            "metric definition '{}' is '{}', not 'published'",
            row.id, row.lifecycle
        )));
    }
    tx.execute(
        "UPDATE metric_definitions SET lifecycle = 'retired', updated_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND lifecycle = 'published'",
        params![org_id, &row.id, now],
    )?;
    let retired = get_definition_by_id(tx, org_id, &row.id)?
        .ok_or_else(|| UaError::internal(format!("metric definition {} missing after retire", row.id)))?;

    let mut ev = Map::new();
    ev.insert("org_id".into(), json!(org_id));
    ev.insert("semantic_model".into(), json!(retired.semantic_model));
    ev.insert("semantic_model_version".into(), json!(retired.semantic_model_version));
    ev.insert("metric".into(), json!(retired.name));
    ev.insert("computation_sha256".into(), json!(retired.computation_sha256));
    ev.insert("runtime".into(), json!("sqlite"));
    ev.insert("retired_by_kind".into(), json!(retired_by_kind));
    ev.insert("retired_by_id".into(), json!(retired_by_id));
    ev.insert("retired_at".into(), json!(now));
    ledger::append(
        tx,
        EventInput::new(org_id, DEFINITION_RETIRED_CHANNEL, Value::Object(ev)).by(retired_by),
    )?;

    Ok(retired)
}

pub fn get_definition_by_id(
    conn: &Connection,
    org_id: &str,
    id: &str,
) -> UaResult<Option<MetricDefinitionRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {DEF_COLUMNS} FROM metric_definitions WHERE org_id = ?1 AND id = ?2"),
            params![org_id, id],
            row_to_def,
        )
        .optional()?)
}

/// Resolve an org-governed custom metric definition for execution or explain:
/// - Without `version`: returns the single active `published` row for `(org_id, name)`.
/// - With `version`: returns the exact `(org_id, name, semantic_model_version)` row
///   if its lifecycle is `published`, `superseded`, or `retired` (refuses `draft`
///   or missing version with `metric_version_not_found`).
pub fn resolve_org_definition(
    conn: &Connection,
    org_id: &str,
    name: &str,
    version: Option<&str>,
) -> UaResult<Option<MetricDefinitionRow>> {
    match version {
        None => Ok(conn
            .query_row(
                &format!(
                    "SELECT {DEF_COLUMNS} FROM metric_definitions \
                     WHERE org_id = ?1 AND name = ?2 AND lifecycle = 'published' LIMIT 1"
                ),
                params![org_id, name],
                row_to_def,
            )
            .optional()?),
        Some(ver) => {
            let row = conn
                .query_row(
                    &format!(
                        "SELECT {DEF_COLUMNS} FROM metric_definitions \
                         WHERE org_id = ?1 AND name = ?2 AND semantic_model_version = ?3 LIMIT 1"
                    ),
                    params![org_id, name, ver],
                    row_to_def,
                )
                .optional()?;
            match row {
                Some(r) if r.lifecycle == "draft" => Err(UaError::invalid_code(
                    "metric_version_not_found",
                    format!("metric '{name}' version '{ver}' is still a draft and cannot be executed"),
                )),
                Some(r) => Ok(Some(r)),
                None => {
                    // Distinguish unknown version on an existing metric from unknown metric name.
                    let exists: bool = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM metric_definitions WHERE org_id = ?1 AND name = ?2)",
                        params![org_id, name],
                        |r| r.get(0),
                    )?;
                    if exists {
                        Err(UaError::invalid_code(
                            "metric_version_not_found",
                            format!("metric '{name}' has no published version matching '{ver}'"),
                        ))
                    } else {
                        Ok(None)
                    }
                }
            }
        }
    }
}

/// List org-governed metric definitions in `org_id`.
pub fn list_org_definitions(
    conn: &Connection,
    org_id: &str,
    dataset: Option<&str>,
    include_drafts: bool,
    include_retired: bool,
) -> UaResult<Vec<MetricDefinitionRow>> {
    let mut lifecycles = vec!["'published'"];
    if include_drafts {
        lifecycles.push("'draft'");
    }
    if include_retired {
        lifecycles.push("'superseded'");
        lifecycles.push("'retired'");
    }
    let lc_list = lifecycles.join(", ");
    let rows = match dataset {
        Some(ds) => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DEF_COLUMNS} FROM metric_definitions \
                 WHERE org_id = ?1 AND dataset = ?2 AND lifecycle IN ({lc_list}) \
                 ORDER BY name ASC, version_num DESC"
            ))?;
            stmt.query_map(params![org_id, ds], row_to_def)?.collect::<Result<Vec<_>, _>>()?
        }
        None => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DEF_COLUMNS} FROM metric_definitions \
                 WHERE org_id = ?1 AND lifecycle IN ({lc_list}) \
                 ORDER BY name ASC, version_num DESC"
            ))?;
            stmt.query_map(params![org_id], row_to_def)?.collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(rows)
}

/// List all non-draft (`published`, `superseded`, `retired`) metric definitions
/// in `org_id` for `StoreDefinitionResolver` snapshotting (`#3158` Slice 3a).
/// Excludes `draft` rows while keeping pinned superseded/retired versions verifiable.
pub fn list_org_definitions_for_resolver(
    conn: &Connection,
    org_id: &str,
) -> UaResult<Vec<MetricDefinitionRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {DEF_COLUMNS} FROM metric_definitions \
         WHERE org_id = ?1 AND lifecycle IN ('published', 'superseded', 'retired') \
         ORDER BY name ASC, version_num DESC"
    ))?;
    let rows = stmt.query_map(params![org_id], row_to_def)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}
