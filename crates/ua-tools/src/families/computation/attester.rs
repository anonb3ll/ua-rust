//! Deterministic attested-computation attester ABI and SQLite attester
//! (`docs/attested-computations.md` §4, task `#3158` Slice 1).
//!
//! Strictly deterministic: zero LLM, zero HTTP, zero `ua-ingress`, zero
//! external I/O. Every mismatch fails closed in a fixed check order.

use std::collections::HashMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sha2::{Digest, Sha256};
use ua_core::time::parse_ts;
use ua_core::{UaError, UaResult};
use ua_store::computation::{
    ATTESTER_VERSION_SQLITE, CHANNEL_EXECUTED, ComputationStore, RUNTIME_SQLITE, StoredComputationReceipt,
    compute_result_commitment, watermark_to_json,
};
use ua_store::ledger::Event;
use ua_store::metrics::{
    DatasetId, FilterOp, MetricFilter, MetricQueryRequest, MetricScope, TimeGrain, resolve_metric,
    strip_sha256_prefix,
};
use ua_store::metrics_store::list_org_definitions_for_resolver;

/// Closed set of fail-closed attestation mismatch codes (`docs/attested-computations.md` §3-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchCode {
    SqlMismatch,
    DefinitionNotFound,
    DimensionNotAllowed,
    ResultMismatch,
    StaleDefinition,
    ScopeViolation,
    TamperedReceipt,
}

impl MismatchCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqlMismatch => "sql_mismatch",
            Self::DefinitionNotFound => "definition_not_found",
            Self::DimensionNotAllowed => "dimension_not_allowed",
            Self::ResultMismatch => "result_mismatch",
            Self::StaleDefinition => "stale_definition",
            Self::ScopeViolation => "scope_violation",
            Self::TamperedReceipt => "tampered_receipt",
        }
    }
}

/// Caller scope passed to [`ComputationAttester::attest`] for org + peer-restricted
/// verification (Step 2 of `docs/attested-computations.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAttestationScope {
    pub org_id: String,
    pub unrestricted: bool,
    pub own_caller: Option<String>,
    pub cost_operator: bool,
    pub own_principal: Option<(String, String)>,
}

/// Immutable computation definition resolved by [`DefinitionResolver`].
#[derive(Debug, Clone)]
pub struct ResolvedDefinition {
    pub semantic_model: String,
    pub semantic_model_version: String,
    pub metric: String,
    pub dataset: DatasetId,
    /// Bare 64-char lowercase hex AST hash (`FieldType::Hex`).
    pub computation_sha256: String,
    pub dimensions: Vec<String>,
    pub allowed_grains: Vec<TimeGrain>,
    pub lifecycle: String,
    pub stale_after_days: u32,
    pub published_at: Option<Timestamp>,
    pub stale_after: Option<Timestamp>,
}

impl ResolvedDefinition {
    pub fn effective_stale_after(&self) -> Option<Timestamp> {
        if let Some(ts) = self.stale_after {
            return Some(ts);
        }
        let published = self.published_at?;
        published.checked_add(SignedDuration::from_hours(i64::from(self.stale_after_days) * 24)).ok()
    }
}

/// Pure-data resolver for immutable computation definitions.
pub trait DefinitionResolver: Send + Sync {
    fn resolve(
        &self,
        semantic_model: &str,
        semantic_model_version: &str,
        metric: &str,
    ) -> Option<ResolvedDefinition>;
}

/// Slice 1 resolver backed by `ua_store::metrics::resolve_metric`.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuiltinDefinitionResolver;

impl DefinitionResolver for BuiltinDefinitionResolver {
    fn resolve(
        &self,
        semantic_model: &str,
        semantic_model_version: &str,
        metric: &str,
    ) -> Option<ResolvedDefinition> {
        let summary = resolve_metric(metric, Some(semantic_model_version)).ok()?;
        if summary.semantic_model != semantic_model {
            return None;
        }
        Some(ResolvedDefinition {
            semantic_model: summary.semantic_model.to_string(),
            semantic_model_version: summary.semantic_model_version,
            metric: summary.name.to_string(),
            dataset: summary.dataset,
            computation_sha256: strip_sha256_prefix(&summary.computation_sha256).to_string(),
            dimensions: summary.dimensions.into_iter().map(str::to_string).collect(),
            allowed_grains: summary.allowed_grains,
            lifecycle: summary.lifecycle.to_string(),
            stale_after_days: summary.stale_after_days,
            published_at: None,
            stale_after: None,
        })
    }
}

/// Snapshot resolver combining org-governed `metric_definitions` (published,
/// superseded, and retired revisions — never drafts) with built-in hub metrics
/// (`#3158` Slice 3a). Holds owned data so [`DefinitionResolver::resolve`]
/// performs zero DB I/O and implements `Send + Sync + 'static`.
#[derive(Debug, Clone, Default)]
pub struct StoreDefinitionResolver {
    org_defs: HashMap<(String, String, String), ResolvedDefinition>,
}

impl StoreDefinitionResolver {
    pub fn load_for_org(conn: &rusqlite::Connection, org_id: &str) -> UaResult<Self> {
        let rows = list_org_definitions_for_resolver(conn, org_id)?;
        let mut org_defs = HashMap::with_capacity(rows.len());
        for row in rows {
            let Ok(spec) = row.validated_spec() else {
                continue;
            };
            let published_at = row.published_at.as_deref().and_then(parse_ts);
            let stale_after = row.stale_after.as_deref().and_then(parse_ts);
            let key = (row.semantic_model.clone(), row.semantic_model_version.clone(), row.name.clone());
            org_defs.insert(
                key,
                ResolvedDefinition {
                    semantic_model: row.semantic_model,
                    semantic_model_version: row.semantic_model_version,
                    metric: row.name,
                    dataset: spec.dataset,
                    computation_sha256: row.computation_sha256,
                    dimensions: spec.dimensions.iter().map(|c| c.sql_name().to_string()).collect(),
                    allowed_grains: spec.allowed_grains,
                    lifecycle: row.lifecycle,
                    stale_after_days: row.stale_after_days,
                    published_at,
                    stale_after,
                },
            );
        }
        Ok(Self { org_defs })
    }
}

impl DefinitionResolver for StoreDefinitionResolver {
    fn resolve(
        &self,
        semantic_model: &str,
        semantic_model_version: &str,
        metric: &str,
    ) -> Option<ResolvedDefinition> {
        if let Some(def) = self.org_defs.get(&(
            semantic_model.to_string(),
            semantic_model_version.to_string(),
            metric.to_string(),
        )) {
            return Some(def.clone());
        }
        BuiltinDefinitionResolver.resolve(semantic_model, semantic_model_version, metric)
    }
}

/// Deterministic verdict produced by a [`ComputationAttester`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationVerdict {
    pub attester_version: &'static str,
    pub mismatch_code: Option<MismatchCode>,
    pub recompiled_sql_sha256: Option<String>,
    pub recomputed_result_commitment: Option<String>,
    pub definition_lifecycle: Option<String>,
}

impl AttestationVerdict {
    pub fn verified(
        attester_version: &'static str,
        recompiled_sql_sha256: String,
        recomputed_result_commitment: String,
    ) -> Self {
        Self {
            attester_version,
            mismatch_code: None,
            recompiled_sql_sha256: Some(recompiled_sql_sha256),
            recomputed_result_commitment: Some(recomputed_result_commitment),
            definition_lifecycle: None,
        }
    }

    pub fn failed(
        attester_version: &'static str,
        code: MismatchCode,
        recompiled_sql_sha256: Option<String>,
        recomputed_result_commitment: Option<String>,
    ) -> Self {
        Self {
            attester_version,
            mismatch_code: Some(code),
            recompiled_sql_sha256,
            recomputed_result_commitment,
            definition_lifecycle: None,
        }
    }

    pub fn with_lifecycle(mut self, lifecycle: String) -> Self {
        self.definition_lifecycle = Some(lifecycle);
        self
    }

    pub fn is_verified(&self) -> bool {
        self.mismatch_code.is_none()
    }
}

/// Deterministic runtime attester trait (no LLM, no HTTP, no external I/O).
pub trait ComputationAttester: Send + Sync {
    fn runtime(&self) -> &'static str;

    #[allow(clippy::too_many_arguments)]
    fn attest(
        &self,
        store: &dyn ComputationStore,
        defs: &dyn DefinitionResolver,
        receipt: &StoredComputationReceipt,
        ledger_event: &Event,
        caller_scope: &ResolvedAttestationScope,
        attested_at: Timestamp,
        strict_freshness: bool,
    ) -> UaResult<AttestationVerdict>;
}

/// Registry of deterministic runtime attesters (Slice 1: `sqlite` only).
pub struct AttesterRegistry {
    by_runtime: HashMap<&'static str, Arc<dyn ComputationAttester>>,
}

impl Default for AttesterRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl AttesterRegistry {
    pub fn builtin() -> Self {
        let mut by_runtime: HashMap<&'static str, Arc<dyn ComputationAttester>> = HashMap::new();
        by_runtime.insert(RUNTIME_SQLITE, Arc::new(SqliteAttester));
        Self { by_runtime }
    }

    pub fn get(&self, runtime: &str) -> UaResult<&Arc<dyn ComputationAttester>> {
        self.by_runtime.get(runtime).ok_or_else(|| {
            UaError::invalid(format!("no deterministic attester registered for runtime '{runtime}'"))
        })
    }
}

/// Built-in deterministic SQLite attester (`ua-sqlite-attester/1`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SqliteAttester;

fn sha256_hex_raw(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical_sha256_prefixed(v: &Value) -> String {
    format!("sha256:{}", sha256_hex_raw(ua_core::canonical::to_string(v).as_bytes()))
}

fn parse_time_grain(raw: &str) -> Option<TimeGrain> {
    match raw {
        "hour" => Some(TimeGrain::Hour),
        "day" => Some(TimeGrain::Day),
        "week" => Some(TimeGrain::Week),
        "month" => Some(TimeGrain::Month),
        _ => None,
    }
}

fn parse_filter_op(raw: &str) -> Option<FilterOp> {
    match raw {
        "eq" => Some(FilterOp::Eq),
        "in" => Some(FilterOp::In),
        "gte" => Some(FilterOp::Gte),
        "lt" => Some(FilterOp::Lt),
        "is_null" => Some(FilterOp::IsNull),
        _ => None,
    }
}

/// Verify step 1: ledger row integrity and internal self-consistency of the stored receipt.
fn verify_receipt_integrity(receipt: &StoredComputationReceipt, ledger_event: &Event) -> Option<Value> {
    if ledger_event.channel != CHANNEL_EXECUTED {
        return None;
    }
    if ledger_event.ulid != receipt.receipt_ulid {
        return None;
    }
    if receipt.receipt_entry_hash.is_empty()
        || ledger_event.entry_hash.as_deref() != Some(receipt.receipt_entry_hash.as_str())
    {
        return None;
    }

    let p = ledger_event.payload.as_object()?;
    let eq_str = |k: &str, want: &str| p.get(k).and_then(Value::as_str) == Some(want);
    if !eq_str("computation_id", &receipt.computation_id)
        || !eq_str("computation_sha256", &receipt.computation_sha256)
        || !eq_str("semantic_model", &receipt.semantic_model)
        || !eq_str("semantic_model_version", &receipt.semantic_model_version)
        || !eq_str("runtime", &receipt.runtime)
        || !eq_str("metric", &receipt.metric)
        || !eq_str("params_digest", &receipt.params_digest)
        || !eq_str("compiled_sql_sha256", &receipt.compiled_sql_sha256)
        || !eq_str("result_commitment", &receipt.result_commitment)
        || !eq_str("as_of", &receipt.as_of)
        || !eq_str("source_query_id", &receipt.source_query_id)
        || !eq_str("scope_mode", &receipt.scope_mode)
        || !eq_str("org_id", &receipt.org_id)
    {
        return None;
    }
    let expected_wm = watermark_to_json(receipt.watermark().as_ref());
    if p.get("watermark") != Some(&expected_wm) {
        return None;
    }

    let params_val: Value = serde_json::from_str(&receipt.params_canonical_json).ok()?;
    if canonical_sha256_prefixed(&params_val) != receipt.params_digest {
        return None;
    }
    if sha256_hex_raw(receipt.compiled_sql.as_bytes()) != receipt.compiled_sql_sha256 {
        return None;
    }
    let result_val: Value = serde_json::from_str(&receipt.result_json).ok()?;
    if !result_val.is_array() {
        return None;
    }
    if compute_result_commitment(&receipt.result_salt, &result_val) != receipt.result_commitment {
        return None;
    }
    Some(params_val)
}

/// Strict exact-key representation of `params_canonical.scope` (`#3158` Slice 3a).
/// Separates `tool_calls` (`unrestricted` / `caller`) from `cost_events`
/// (`cost_operator` / `(principal_kind, principal_id)`) so cross-domain scope
/// forgery is rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptScopeSpec {
    ToolCallsAll { org_id: String },
    ToolCallsOwn { org_id: String, scope_mode: String, caller: String },
    CostEventsAll { org_id: String },
    CostEventsOwnPrincipal { org_id: String, principal_kind: String, principal_id: String },
    OrgOnly { org_id: String },
}

impl ReceiptScopeSpec {
    pub fn parse(scope_val: &Value) -> Option<Self> {
        let obj = scope_val.as_object()?;
        let org_id = obj.get("org_id")?.as_str().filter(|s| !s.is_empty())?.to_string();
        let scope_mode = obj.get("scope_mode")?.as_str()?;
        match (scope_mode, obj.len()) {
            ("all", 3) if obj.get("caller") == Some(&Value::Null) => Some(Self::ToolCallsAll { org_id }),
            ("all", 4)
                if obj.get("principal_kind") == Some(&Value::Null)
                    && obj.get("principal_id") == Some(&Value::Null) =>
            {
                Some(Self::CostEventsAll { org_id })
            }
            ("own_calls" | "note_reader", 3) => {
                let caller = obj.get("caller")?.as_str().filter(|s| !s.is_empty())?.to_string();
                Some(Self::ToolCallsOwn { org_id, scope_mode: scope_mode.to_string(), caller })
            }
            ("own_principal", 4) => {
                let principal_kind =
                    obj.get("principal_kind")?.as_str().filter(|s| !s.is_empty())?.to_string();
                let principal_id = obj.get("principal_id")?.as_str().filter(|s| !s.is_empty())?.to_string();
                Some(Self::CostEventsOwnPrincipal { org_id, principal_kind, principal_id })
            }
            ("org_only", 2) => Some(Self::OrgOnly { org_id }),
            _ => None,
        }
    }

    pub fn org_id(&self) -> &str {
        match self {
            Self::ToolCallsAll { org_id }
            | Self::ToolCallsOwn { org_id, .. }
            | Self::CostEventsAll { org_id }
            | Self::CostEventsOwnPrincipal { org_id, .. }
            | Self::OrgOnly { org_id } => org_id,
        }
    }

    pub fn scope_mode(&self) -> &str {
        match self {
            Self::ToolCallsAll { .. } | Self::CostEventsAll { .. } => "all",
            Self::ToolCallsOwn { scope_mode, .. } => scope_mode,
            Self::CostEventsOwnPrincipal { .. } => "own_principal",
            Self::OrgOnly { .. } => "org_only",
        }
    }

    pub fn matches_dataset(&self, dataset: DatasetId) -> bool {
        match self {
            Self::ToolCallsAll { .. } | Self::ToolCallsOwn { .. } => matches!(dataset, DatasetId::ToolCalls),
            Self::CostEventsAll { .. } | Self::CostEventsOwnPrincipal { .. } => {
                matches!(dataset, DatasetId::CostEvents)
            }
            Self::OrgOnly { .. } => {
                matches!(dataset, DatasetId::Tasks | DatasetId::Delegations | DatasetId::Approvals)
            }
        }
    }

    /// Reconstruct least-privilege [`MetricScope`] for SQL re-compilation.
    /// Never sets both `unrestricted` and `cost_operator`.
    pub fn to_metric_scope(&self) -> MetricScope {
        match self {
            Self::ToolCallsAll { org_id } => MetricScope {
                org_id: org_id.clone(),
                unrestricted: true,
                own_caller: None,
                cost_operator: false,
                own_principal: None,
            },
            Self::ToolCallsOwn { org_id, caller, .. } => MetricScope {
                org_id: org_id.clone(),
                unrestricted: false,
                own_caller: Some(caller.clone()),
                cost_operator: false,
                own_principal: None,
            },
            Self::CostEventsAll { org_id } => MetricScope {
                org_id: org_id.clone(),
                unrestricted: false,
                own_caller: None,
                cost_operator: true,
                own_principal: None,
            },
            Self::CostEventsOwnPrincipal { org_id, principal_kind, principal_id } => MetricScope {
                org_id: org_id.clone(),
                unrestricted: false,
                own_caller: None,
                cost_operator: false,
                own_principal: Some((principal_kind.clone(), principal_id.clone())),
            },
            Self::OrgOnly { org_id } => MetricScope {
                org_id: org_id.clone(),
                unrestricted: false,
                own_caller: None,
                cost_operator: false,
                own_principal: None,
            },
        }
    }

    pub fn caller_can_access(&self, caller_scope: &ResolvedAttestationScope) -> bool {
        if caller_scope.org_id != self.org_id() {
            return false;
        }
        match self {
            Self::ToolCallsAll { .. } => caller_scope.unrestricted,
            Self::ToolCallsOwn { caller, .. } => {
                caller_scope.unrestricted || caller_scope.own_caller.as_deref() == Some(caller.as_str())
            }
            Self::CostEventsAll { .. } => caller_scope.cost_operator,
            Self::CostEventsOwnPrincipal { principal_kind, principal_id, .. } => {
                caller_scope.cost_operator
                    || caller_scope
                        .own_principal
                        .as_ref()
                        .is_some_and(|(k, id)| k == principal_kind && id == principal_id)
            }
            Self::OrgOnly { .. } => true,
        }
    }
}

/// Parse and cross-check `params_canonical.scope` against `receipt.{org_id, scope_mode}`.
pub fn parse_receipt_scope_spec(receipt: &StoredComputationReceipt) -> Option<ReceiptScopeSpec> {
    let params_val: Value = serde_json::from_str(&receipt.params_canonical_json).ok()?;
    let spec = ReceiptScopeSpec::parse(params_val.get("scope")?)?;
    if spec.org_id() != receipt.org_id || spec.scope_mode() != receipt.scope_mode {
        return None;
    }
    Some(spec)
}

/// Extract the bound restricted caller label from `params_canonical.scope.caller`.
pub fn receipt_bound_caller(receipt: &StoredComputationReceipt) -> Option<String> {
    match parse_receipt_scope_spec(receipt)? {
        ReceiptScopeSpec::ToolCallsOwn { caller, .. } => Some(caller),
        _ => None,
    }
}

/// Check whether `caller_scope` is authorized to view/verify `receipt` without
/// crossing org, `tool_calls` caller, or `cost_events` operator/principal boundaries.
pub fn caller_can_access_receipt(
    receipt: &StoredComputationReceipt,
    caller_scope: &ResolvedAttestationScope,
) -> bool {
    let Some(spec) = parse_receipt_scope_spec(receipt) else {
        return false;
    };
    spec.caller_can_access(caller_scope)
}

/// Reconstruct the [`ReceiptScopeSpec`] and least-privilege [`MetricScope`] bound in
/// `params_canonical.scope`, validating against `receipt`, `ledger_event`, and `caller_scope`.
fn verify_and_extract_scope(
    receipt: &StoredComputationReceipt,
    ledger_event: &Event,
    params_val: &Value,
    caller_scope: &ResolvedAttestationScope,
) -> Option<(ReceiptScopeSpec, MetricScope)> {
    if receipt.org_id != ledger_event.org_id {
        return None;
    }
    let spec = ReceiptScopeSpec::parse(params_val.get("scope")?)?;
    if spec.org_id() != receipt.org_id || spec.scope_mode() != receipt.scope_mode {
        return None;
    }
    if !spec.caller_can_access(caller_scope) {
        return None;
    }
    let metric_scope = spec.to_metric_scope();
    Some((spec, metric_scope))
}

impl ComputationAttester for SqliteAttester {
    fn runtime(&self) -> &'static str {
        RUNTIME_SQLITE
    }

    #[allow(clippy::too_many_arguments)]
    fn attest(
        &self,
        store: &dyn ComputationStore,
        defs: &dyn DefinitionResolver,
        receipt: &StoredComputationReceipt,
        ledger_event: &Event,
        caller_scope: &ResolvedAttestationScope,
        attested_at: Timestamp,
        strict_freshness: bool,
    ) -> UaResult<AttestationVerdict> {
        // Step 1: Receipt integrity (ledger event + digests + salted commitment).
        let Some(params_val) = verify_receipt_integrity(receipt, ledger_event) else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            ));
        };

        // Step 2: Scope verification & peer-restricted oracle guard.
        let Some((scope_spec, bound_scope)) =
            verify_and_extract_scope(receipt, ledger_event, &params_val, caller_scope)
        else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::ScopeViolation,
                None,
                None,
            ));
        };

        // Step 3: Immutable definition lookup, lifecycle & dataset cross-check, AST hash check.
        let Some(def) =
            defs.resolve(&receipt.semantic_model, &receipt.semantic_model_version, &receipt.metric)
        else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::DefinitionNotFound,
                None,
                None,
            ));
        };
        if !matches!(def.lifecycle.as_str(), "published" | "superseded" | "retired") {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::DefinitionNotFound,
                None,
                None,
            ));
        }
        let lifecycle = def.lifecycle.clone();
        if !scope_spec.matches_dataset(def.dataset) {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::ScopeViolation,
                None,
                None,
            )
            .with_lifecycle(lifecycle));
        }
        if def.computation_sha256 != receipt.computation_sha256 {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            )
            .with_lifecycle(lifecycle));
        }

        // Step 4: Staleness gate (`stale_after` vs `as_of` / `attested_at`).
        let Some(as_of_ts) = parse_ts(&receipt.as_of) else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            )
            .with_lifecycle(lifecycle));
        };
        if let Some(limit) = def.effective_stale_after()
            && (as_of_ts >= limit || (strict_freshness && attested_at >= limit))
        {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::StaleDefinition,
                None,
                None,
            )
            .with_lifecycle(lifecycle));
        }

        // Step 5: Parameter & dimension validation against definition allow-lists.
        let Some(dims_arr) = params_val.get("dimensions").and_then(Value::as_array) else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            ));
        };
        let mut dimensions = Vec::with_capacity(dims_arr.len());
        for d in dims_arr {
            let Some(name) = d.as_str() else {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::TamperedReceipt,
                    None,
                    None,
                ));
            };
            if !def.dimensions.iter().any(|allowed| allowed == name) {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::DimensionNotAllowed,
                    None,
                    None,
                ));
            }
            dimensions.push(name.to_string());
        }

        let time_grain = match params_val.get("time_grain") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let Some(g) = parse_time_grain(s) else {
                    return Ok(AttestationVerdict::failed(
                        ATTESTER_VERSION_SQLITE,
                        MismatchCode::DimensionNotAllowed,
                        None,
                        None,
                    ));
                };
                if !def.allowed_grains.contains(&g) {
                    return Ok(AttestationVerdict::failed(
                        ATTESTER_VERSION_SQLITE,
                        MismatchCode::DimensionNotAllowed,
                        None,
                        None,
                    ));
                }
                Some(g)
            }
            _ => {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::TamperedReceipt,
                    None,
                    None,
                ));
            }
        };

        let Some(filters_arr) = params_val.get("filters").and_then(Value::as_array) else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            ));
        };
        let mut filters = Vec::with_capacity(filters_arr.len());
        for f in filters_arr {
            let Some(obj) = f.as_object() else {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::TamperedReceipt,
                    None,
                    None,
                ));
            };
            let Some(dim) = obj.get("dimension").and_then(Value::as_str) else {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::TamperedReceipt,
                    None,
                    None,
                ));
            };
            if !def.dimensions.iter().any(|allowed| allowed == dim) {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::DimensionNotAllowed,
                    None,
                    None,
                ));
            }
            let Some(op) = obj.get("op").and_then(Value::as_str).and_then(parse_filter_op) else {
                return Ok(AttestationVerdict::failed(
                    ATTESTER_VERSION_SQLITE,
                    MismatchCode::TamperedReceipt,
                    None,
                    None,
                ));
            };
            filters.push(MetricFilter {
                dimension: dim.to_string(),
                op,
                operand: obj.get("operand").cloned(),
            });
        }

        let since = params_val.get("since").and_then(Value::as_str).map(str::to_string);
        let limit = params_val.get("limit").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok());
        let req = MetricQueryRequest {
            metric: receipt.metric.clone(),
            semantic_model_version: Some(receipt.semantic_model_version.clone()),
            dimensions,
            time_grain,
            filters,
            since,
            as_of: Some(receipt.as_of.clone()),
            limit,
            watermark: receipt.watermark(),
        };

        // Step 6: Deterministic SQL re-derivation (`sql_mismatch`).
        let recompiled = match store.compile_metric_plan(&req, &bound_scope, as_of_ts) {
            Ok(c) => c,
            Err(e) => {
                let code = match e.reason_code() {
                    Some("dimension_not_allowed") => MismatchCode::DimensionNotAllowed,
                    Some("metric_version_mismatch" | "metric_version_not_found") => {
                        MismatchCode::DefinitionNotFound
                    }
                    _ => MismatchCode::SqlMismatch,
                };
                return Ok(
                    AttestationVerdict::failed(ATTESTER_VERSION_SQLITE, code, None, None)
                        .with_lifecycle(lifecycle),
                );
            }
        };
        if recompiled.compiled_sql_sha256 != receipt.compiled_sql_sha256
            || recompiled.params_digest != receipt.params_digest
        {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::SqlMismatch,
                Some(recompiled.compiled_sql_sha256),
                None,
            )
            .with_lifecycle(lifecycle));
        }

        // Step 7: Authoritative re-execution & salted commitment comparison (`result_mismatch`).
        let recompiled_sql_sha256 = recompiled.compiled_sql_sha256.clone();
        let exec = store.execute_metric_plan(&req, &bound_scope, as_of_ts)?;
        let recomputed_commitment = compute_result_commitment(&receipt.result_salt, &Value::Array(exec.rows));
        if recomputed_commitment != receipt.result_commitment {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::ResultMismatch,
                Some(recompiled_sql_sha256),
                Some(recomputed_commitment),
            )
            .with_lifecycle(lifecycle));
        }

        Ok(AttestationVerdict::verified(
            ATTESTER_VERSION_SQLITE,
            recompiled_sql_sha256,
            recomputed_commitment,
        )
        .with_lifecycle(lifecycle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ua_store::metrics::compile_metric;

    fn sample_receipt(scope_mode: &str, scope_json: Value) -> StoredComputationReceipt {
        StoredComputationReceipt {
            computation_id: "01TESTCOMPUTATION000000000".into(),
            org_id: ua_core::DEFAULT_ORG.into(),
            source_query_id: "q_01TESTQUERY0000000000000".into(),
            receipt_seq: 1,
            receipt_ulid: "01TESTLEDGERULID0000000000".into(),
            receipt_entry_hash: "d".repeat(64),
            semantic_model: "ua_hub_operations".into(),
            semantic_model_version: "ua_hub_operations@1".into(),
            computation_sha256: "a".repeat(64),
            metric: "tool_call_error_rate".into(),
            runtime: RUNTIME_SQLITE.into(),
            params_canonical_json: json!({ "scope": scope_json }).to_string(),
            params_digest: "sha256:abc".into(),
            compiled_sql: "SELECT 1".into(),
            compiled_sql_sha256: "b".repeat(64),
            result_salt: "c".repeat(64),
            result_json: "[]".into(),
            result_commitment: "sha256:def".into(),
            as_of: "2026-12-24T00:00:00+00:00".into(),
            watermark_table: None,
            watermark_max_id: None,
            scope_mode: scope_mode.into(),
            point_in_time: "append_only".into(),
            created_at: "2026-12-24T00:00:00+00:00".into(),
        }
    }

    fn sample_event(receipt: &StoredComputationReceipt) -> Event {
        Event {
            seq: 1,
            ulid: receipt.receipt_ulid.clone(),
            channel: "agent.computation.executed".into(),
            payload: json!({}),
            originator: Some("op-1".into()),
            episode_id: None,
            causal_parent_id: None,
            created_at: receipt.created_at.clone(),
            dedupe_key: None,
            prev_hash: None,
            entry_hash: Some(receipt.receipt_entry_hash.clone()),
            org_id: ua_core::DEFAULT_ORG.into(),
        }
    }

    #[test]
    fn tool_calls_all_receipt_never_reconstructs_cost_operator_scope() {
        let receipt = sample_receipt(
            "all",
            json!({
                "org_id": ua_core::DEFAULT_ORG,
                "scope_mode": "all",
                "caller": null
            }),
        );
        let ledger_event = sample_event(&receipt);
        let caller_scope = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: None,
        };
        let params_val: Value = serde_json::from_str(&receipt.params_canonical_json).unwrap();
        let (spec, scope) = verify_and_extract_scope(&receipt, &ledger_event, &params_val, &caller_scope)
            .expect("tool_calls all receipt must reconstruct for unrestricted caller");
        assert!(spec.matches_dataset(DatasetId::ToolCalls));
        assert!(!spec.matches_dataset(DatasetId::CostEvents));
        assert!(scope.unrestricted);
        assert!(!scope.cost_operator, "tool_calls 'all' receipt must never widen to cost_operator");
        assert!(scope.own_principal.is_none());

        let cost_req = MetricQueryRequest {
            metric: "cost_spend_microusd".into(),
            semantic_model_version: None,
            dimensions: vec![],
            time_grain: None,
            filters: vec![],
            since: None,
            as_of: Some(receipt.as_of.clone()),
            limit: None,
            watermark: None,
        };
        let err = match compile_metric(&cost_req, &scope, parse_ts(&receipt.as_of).unwrap()) {
            Ok(_) => panic!("cost_events metric must refuse tool_calls 'all' reconstructed scope"),
            Err(e) => e,
        };
        assert_eq!(err.reason_code(), Some("cost_scope_required"));
    }

    #[test]
    fn receipt_scope_spec_enforces_exact_keys_and_domain_separation() {
        // 1. cost_events "all" sets cost_operator=true, unrestricted=false, and refuses non-cost-operator.
        let cost_all = sample_receipt(
            "all",
            json!({
                "org_id": ua_core::DEFAULT_ORG,
                "scope_mode": "all",
                "principal_kind": null,
                "principal_id": null
            }),
        );
        let cost_all_ev = sample_event(&cost_all);
        let unrestricted_only = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: Some(("agent".into(), "a1".into())),
        };
        let cost_op_only = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: false,
            own_caller: Some("op-1".into()),
            cost_operator: true,
            own_principal: Some(("user".into(), "u-op".into())),
        };
        assert!(!caller_can_access_receipt(&cost_all, &unrestricted_only));
        assert!(caller_can_access_receipt(&cost_all, &cost_op_only));
        let pv: Value = serde_json::from_str(&cost_all.params_canonical_json).unwrap();
        let (spec, scope) =
            verify_and_extract_scope(&cost_all, &cost_all_ev, &pv, &cost_op_only).expect("cost all");
        assert!(spec.matches_dataset(DatasetId::CostEvents));
        assert!(!spec.matches_dataset(DatasetId::ToolCalls));
        assert!(scope.cost_operator);
        assert!(!scope.unrestricted);

        // 2. cost_events "own_principal" allows matching (kind, id) or cost_operator; refuses peer or wrong kind.
        let cost_own = sample_receipt(
            "own_principal",
            json!({
                "org_id": ua_core::DEFAULT_ORG,
                "scope_mode": "own_principal",
                "principal_kind": "agent",
                "principal_id": "a1"
            }),
        );
        let same_agent = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: false,
            own_caller: Some("other-label".into()),
            cost_operator: false,
            own_principal: Some(("agent".into(), "a1".into())),
        };
        let wrong_kind = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: Some(("user".into(), "a1".into())),
        };
        let peer_agent = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: Some(("agent".into(), "a2".into())),
        };
        assert!(caller_can_access_receipt(&cost_own, &same_agent));
        assert!(caller_can_access_receipt(&cost_own, &cost_op_only));
        assert!(!caller_can_access_receipt(&cost_own, &wrong_kind));
        assert!(!caller_can_access_receipt(&cost_own, &peer_agent));

        // 3. org_only reconstructs with neither unrestricted nor cost_operator.
        let org_only = sample_receipt(
            "org_only",
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "org_only" }),
        );
        let spec_org = parse_receipt_scope_spec(&org_only).expect("org_only parses");
        assert!(spec_org.matches_dataset(DatasetId::Tasks));
        assert!(!spec_org.matches_dataset(DatasetId::ToolCalls));
        assert!(!spec_org.matches_dataset(DatasetId::CostEvents));
        let ms_org = spec_org.to_metric_scope();
        assert!(!ms_org.unrestricted && !ms_org.cost_operator && ms_org.own_principal.is_none());

        // 4. Forged / extra / mixed keys fail closed.
        for forged in [
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "all", "caller": null, "extra": 1 }),
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "all", "caller": null, "principal_kind": null, "principal_id": null }),
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "own_principal", "principal_kind": "agent", "principal_id": "a1", "caller": "a1" }),
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "org_only", "caller": null }),
            json!({ "org_id": ua_core::DEFAULT_ORG, "scope_mode": "all", "caller": "a1" }),
        ] {
            assert!(ReceiptScopeSpec::parse(&forged).is_none(), "forged scope must fail closed: {forged}");
        }
    }
}
