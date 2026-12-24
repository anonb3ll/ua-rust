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
    FilterOp, MetricFilter, MetricQueryRequest, MetricScope, TimeGrain, compile_metric, resolve_metric,
    strip_sha256_prefix,
};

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
}

/// Immutable published computation definition resolved by [`DefinitionResolver`].
#[derive(Debug, Clone)]
pub struct ResolvedDefinition {
    pub semantic_model: String,
    pub semantic_model_version: String,
    pub metric: String,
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

/// Deterministic verdict produced by a [`ComputationAttester`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationVerdict {
    pub attester_version: &'static str,
    pub mismatch_code: Option<MismatchCode>,
    pub recompiled_sql_sha256: Option<String>,
    pub recomputed_result_commitment: Option<String>,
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
        }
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

/// Extract the bound restricted caller label from `params_canonical.scope.caller`.
pub fn receipt_bound_caller(receipt: &StoredComputationReceipt) -> Option<String> {
    let params_val: Value = serde_json::from_str(&receipt.params_canonical_json).ok()?;
    params_val
        .get("scope")
        .and_then(|s| s.get("caller"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Check whether `caller_scope` is authorized to view/verify `receipt` without
/// crossing org or peer-restricted caller boundaries.
pub fn caller_can_access_receipt(
    receipt: &StoredComputationReceipt,
    caller_scope: &ResolvedAttestationScope,
) -> bool {
    if caller_scope.org_id != receipt.org_id {
        return false;
    }
    match receipt.scope_mode.as_str() {
        "all" => caller_scope.unrestricted,
        "own_calls" | "own_principal" | "note_reader" => {
            if caller_scope.unrestricted {
                return true;
            }
            let Some(bound) = receipt_bound_caller(receipt) else {
                return false;
            };
            caller_scope.own_caller.as_deref() == Some(bound.as_str())
        }
        "org_only" => true,
        _ => false,
    }
}

/// Reconstruct the [`MetricScope`] bound in `params_canonical.scope` and validate
/// it against `receipt`, `ledger_event`, and `caller_scope`.
fn verify_and_extract_scope(
    receipt: &StoredComputationReceipt,
    ledger_event: &Event,
    params_val: &Value,
    caller_scope: &ResolvedAttestationScope,
) -> Option<MetricScope> {
    if receipt.org_id != ledger_event.org_id {
        return None;
    }
    let scope_obj = params_val.get("scope")?.as_object()?;
    if scope_obj.get("org_id").and_then(Value::as_str) != Some(receipt.org_id.as_str()) {
        return None;
    }
    if scope_obj.get("scope_mode").and_then(Value::as_str) != Some(receipt.scope_mode.as_str()) {
        return None;
    }
    if !caller_can_access_receipt(receipt, caller_scope) {
        return None;
    }
    match receipt.scope_mode.as_str() {
        "all" => Some(MetricScope {
            org_id: receipt.org_id.clone(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: None,
        }),
        "own_calls" | "note_reader" => {
            let bound = scope_obj.get("caller").and_then(Value::as_str).filter(|s| !s.is_empty())?;
            Some(MetricScope {
                org_id: receipt.org_id.clone(),
                unrestricted: false,
                own_caller: Some(bound.to_string()),
                cost_operator: false,
                own_principal: None,
            })
        }
        "own_principal" => {
            let kind = scope_obj.get("principal_kind").and_then(Value::as_str).filter(|s| !s.is_empty())?;
            let id = scope_obj.get("principal_id").and_then(Value::as_str).filter(|s| !s.is_empty())?;
            Some(MetricScope {
                org_id: receipt.org_id.clone(),
                unrestricted: false,
                own_caller: None,
                cost_operator: false,
                own_principal: Some((kind.to_string(), id.to_string())),
            })
        }
        "org_only" => Some(MetricScope {
            org_id: receipt.org_id.clone(),
            unrestricted: true,
            own_caller: None,
            cost_operator: false,
            own_principal: None,
        }),
        _ => None,
    }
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
        let Some(bound_scope) = verify_and_extract_scope(receipt, ledger_event, &params_val, caller_scope)
        else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::ScopeViolation,
                None,
                None,
            ));
        };

        // Step 3: Immutable definition lookup & AST hash check.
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
        if def.lifecycle != "published" {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::DefinitionNotFound,
                None,
                None,
            ));
        }
        if def.computation_sha256 != receipt.computation_sha256 {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            ));
        }

        // Step 4: Staleness gate (`stale_after` vs `as_of` / `attested_at`).
        let Some(as_of_ts) = parse_ts(&receipt.as_of) else {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::TamperedReceipt,
                None,
                None,
            ));
        };
        if let Some(limit) = def.effective_stale_after()
            && (as_of_ts >= limit || (strict_freshness && attested_at >= limit))
        {
            return Ok(AttestationVerdict::failed(
                ATTESTER_VERSION_SQLITE,
                MismatchCode::StaleDefinition,
                None,
                None,
            ));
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
        let recompiled = match compile_metric(&req, &bound_scope, as_of_ts) {
            Ok(c) => c,
            Err(e) => {
                let code = match e.reason_code() {
                    Some("dimension_not_allowed") => MismatchCode::DimensionNotAllowed,
                    Some("metric_version_mismatch") => MismatchCode::DefinitionNotFound,
                    _ => MismatchCode::SqlMismatch,
                };
                return Ok(AttestationVerdict::failed(ATTESTER_VERSION_SQLITE, code, None, None));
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
            ));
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
            ));
        }

        Ok(AttestationVerdict::verified(
            ATTESTER_VERSION_SQLITE,
            recompiled_sql_sha256,
            recomputed_commitment,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tool_calls_all_receipt_never_reconstructs_cost_operator_scope() {
        let receipt = StoredComputationReceipt {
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
            params_canonical_json: json!({
                "scope": {
                    "org_id": ua_core::DEFAULT_ORG,
                    "scope_mode": "all",
                    "caller": null
                }
            })
            .to_string(),
            params_digest: "sha256:abc".into(),
            compiled_sql: "SELECT 1".into(),
            compiled_sql_sha256: "b".repeat(64),
            result_salt: "c".repeat(64),
            result_json: "[]".into(),
            result_commitment: "sha256:def".into(),
            as_of: "2026-12-24T00:00:00+00:00".into(),
            watermark_table: None,
            watermark_max_id: None,
            scope_mode: "all".into(),
            point_in_time: "append_only".into(),
            created_at: "2026-12-24T00:00:00+00:00".into(),
        };
        let ledger_event = Event {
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
        };
        let caller_scope = ResolvedAttestationScope {
            org_id: ua_core::DEFAULT_ORG.into(),
            unrestricted: true,
            own_caller: None,
        };
        let params_val: Value = serde_json::from_str(&receipt.params_canonical_json).unwrap();
        let scope = verify_and_extract_scope(&receipt, &ledger_event, &params_val, &caller_scope)
            .expect("tool_calls all receipt must reconstruct for unrestricted caller");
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
}
