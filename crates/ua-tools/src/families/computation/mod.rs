//! Attested computation tools (`docs/attested-computations.md`, task `#3158` Slice 1):
//! `computation_execute`, `computation_verify`, `computation_get`, and `computation_list`.
//!
//! All SQL and ledger writes live in `ua_store::computation` and `ua_store::metrics`;
//! deterministic verification runs through [`attester::AttesterRegistry`] with zero LLM
//! or external I/O.

pub mod attester;

use jiff::Timestamp;
use rusqlite::TransactionBehavior;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::time::format_ts;
use ua_core::{UaError, UaResult};
use ua_store::computation::{
    CHANNEL_VERIFIED, NewComputationReceipt, NewComputationVerdict, RUNTIME_SQLITE, SqliteComputationStore,
    StoredComputationReceipt, compute_result_commitment, generate_result_salt, get_receipt,
    get_receipt_event, list_receipts_page, list_verdicts, record_receipt, record_verdict, watermark_to_json,
};
use ua_store::ledger::Event;
use ua_store::metrics::{
    FilterOp, MetricFilter, MetricQueryRequest, MetricScope, TimeGrain, compile_metric_for_org,
    read_dataset_watermark, resolve_metric_for_org, run_compiled_metric_for_org, strip_sha256_prefix,
};
use ulid::Ulid;

use self::attester::{
    AttestationVerdict, AttesterRegistry, DefinitionResolver, ResolvedAttestationScope,
    StoreDefinitionResolver, caller_can_access_receipt, parse_receipt_scope_spec,
};
use super::metrics::metric_scope_on_conn;
use crate::registry::{Registry, ToolCtx, tool};

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ComputationFilterArg {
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
struct ComputationExecuteArgs {
    /// Registered metric name (see `metric_list`).
    metric: String,
    /// Optional `"sha256:<hex>"` semantic model version pin (`metric_version_mismatch` on mismatch).
    #[serde(default)]
    semantic_model_version: Option<String>,
    /// Optional grouping dimensions; every entry must appear in the metric's allow-list.
    #[serde(default)]
    dimensions: Option<Vec<String>>,
    /// Optional UTC time bucket grain (`"hour"`, `"day"`, `"week"`, `"month"`).
    #[serde(default)]
    time_grain: Option<String>,
    /// Optional structured filter predicates on allow-listed dimensions.
    #[serde(default)]
    filters: Option<Vec<ComputationFilterArg>>,
    /// Optional RFC 3339 UTC lower bound on the metric's `default_time_dimension`.
    #[serde(default)]
    since: Option<String>,
    /// Optional RFC 3339 UTC upper bound (defaults to the hub clock `now()`).
    #[serde(default)]
    as_of: Option<String>,
    /// Group row limit (`1..=1000`, default `100`).
    #[serde(default)]
    limit: Option<usize>,
    /// Run deterministic verification immediately (default `true`).
    #[serde(default)]
    verify: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ComputationVerifyArgs {
    /// Computation ULID returned by `computation_execute`.
    computation_id: String,
    /// Also fail if `attested_at >= stale_after` (default `false`).
    #[serde(default)]
    strict_freshness: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ComputationGetArgs {
    /// Computation ULID returned by `computation_execute`.
    computation_id: String,
    /// Include stored canonical result rows (default `true`).
    #[serde(default)]
    include_rows: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ComputationListArgs {
    /// Optional metric name filter.
    #[serde(default)]
    metric: Option<String>,
    /// Maximum receipts to return (`1..=200`, default `50`).
    #[serde(default)]
    limit: Option<usize>,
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

pub(crate) fn attestation_scope_from_metric_scope(scope: &MetricScope) -> ResolvedAttestationScope {
    ResolvedAttestationScope {
        org_id: scope.org_id.clone(),
        unrestricted: scope.unrestricted,
        own_caller: scope.own_caller.clone(),
        cost_operator: scope.cost_operator,
        own_principal: scope.own_principal.clone(),
    }
}

/// Warning attached to a `verified` receipt whose definition is past
/// `stale_after` at evaluation time (`docs/attested-computations.md` §6).
pub const STALE_DEFINITION_WARNING: &str = "definition past stale_after; re-verify before acting";

/// Effective read/display attestation state for one stored receipt at `eval_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedAttestation {
    /// `"verified"`, `"stale"`, `"pending"`, or `"failed"`.
    pub status: &'static str,
    pub stale: bool,
    pub stale_after: Option<String>,
    pub warning: Option<&'static str>,
    pub verdict_id: Option<String>,
    pub mismatch_code: Option<String>,
    /// Lifecycle of the pinned definition (`"published"`, `"superseded"`, or `"retired"`).
    pub definition_lifecycle: Option<String>,
}

/// Evaluate the effective attestation status (including staleness) of a stored
/// receipt from its ledger verdicts and definition resolver (`#3158` Slice 2/3a).
pub fn evaluate_receipt_attestation(
    receipt: &StoredComputationReceipt,
    verdicts: &[Event],
    eval_at: Timestamp,
    defs: &dyn DefinitionResolver,
) -> EvaluatedAttestation {
    let resolved_non_draft_lifecycle = || {
        defs.resolve(&receipt.semantic_model, &receipt.semantic_model_version, &receipt.metric)
            .filter(|d| matches!(d.lifecycle.as_str(), "published" | "superseded" | "retired"))
            .map(|d| d.lifecycle)
    };
    let Some(latest) = verdicts.last() else {
        return EvaluatedAttestation {
            status: "pending",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id: None,
            mismatch_code: None,
            definition_lifecycle: resolved_non_draft_lifecycle(),
        };
    };
    let verdict_id = latest.payload.get("verdict_id").and_then(Value::as_str).map(str::to_string);
    if latest.channel != CHANNEL_VERIFIED {
        let mismatch_code = latest.payload.get("mismatch_code").and_then(Value::as_str).map(str::to_string);
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code,
            definition_lifecycle: resolved_non_draft_lifecycle(),
        };
    }
    // Re-check mutable `computation_receipts` columns (`result_json`, `as_of`,
    // `semantic_model`, `semantic_model_version`, `computation_sha256`, and
    // resolved `metric` definition hash) against the hash-chained verdict event
    // before returning `verified` or `stale`. Post-verdict SQLite edits must fail closed.
    let verdict_commitment = latest.payload.get("result_commitment").and_then(Value::as_str);
    let verdict_recomputed = latest.payload.get("recomputed_result_commitment").and_then(Value::as_str);
    let verdict_as_of = latest.payload.get("as_of").and_then(Value::as_str);
    let verdict_model = latest.payload.get("semantic_model").and_then(Value::as_str);
    let verdict_version = latest.payload.get("semantic_model_version").and_then(Value::as_str);
    let verdict_comp_sha = latest.payload.get("computation_sha256").and_then(Value::as_str);
    let parsed_rows = serde_json::from_str::<Value>(&receipt.result_json).ok();
    let metadata_ok = verdict_as_of == Some(receipt.as_of.as_str())
        && verdict_model == Some(receipt.semantic_model.as_str())
        && verdict_version == Some(receipt.semantic_model_version.as_str())
        && verdict_comp_sha == Some(receipt.computation_sha256.as_str());
    let commitment_ok = match (verdict_commitment, verdict_recomputed, parsed_rows.as_ref()) {
        (Some(vc), Some(vr), Some(rows)) => {
            let live = compute_result_commitment(&receipt.result_salt, rows);
            live == vc && live == vr
        }
        _ => false,
    };
    if !metadata_ok || !commitment_ok {
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code: Some("tampered_receipt".into()),
            definition_lifecycle: None,
        };
    }
    let Some(def) = defs.resolve(&receipt.semantic_model, &receipt.semantic_model_version, &receipt.metric)
    else {
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code: Some("definition_not_found".into()),
            definition_lifecycle: None,
        };
    };
    if !matches!(def.lifecycle.as_str(), "published" | "superseded" | "retired") {
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code: Some("definition_not_found".into()),
            definition_lifecycle: None,
        };
    }
    let def_lifecycle = Some(def.lifecycle.clone());
    if !parse_receipt_scope_spec(receipt).is_some_and(|spec| spec.matches_dataset(def.dataset)) {
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code: Some("scope_violation".into()),
            definition_lifecycle: def_lifecycle,
        };
    }
    if def.metric != receipt.metric || def.computation_sha256 != receipt.computation_sha256 {
        return EvaluatedAttestation {
            status: "failed",
            stale: false,
            stale_after: None,
            warning: None,
            verdict_id,
            mismatch_code: Some("tampered_receipt".into()),
            definition_lifecycle: def_lifecycle,
        };
    }
    let stale_limit = def.effective_stale_after().or_else(|| {
        receipt.as_of.parse::<Timestamp>().ok().and_then(|ts| {
            ts.checked_add(jiff::SignedDuration::from_hours(i64::from(def.stale_after_days) * 24)).ok()
        })
    });
    let stale_after = stale_limit.map(ua_core::time::format_ts);
    if stale_limit.is_some_and(|lim| eval_at >= lim) {
        EvaluatedAttestation {
            status: "stale",
            stale: true,
            stale_after,
            warning: Some(STALE_DEFINITION_WARNING),
            verdict_id,
            mismatch_code: None,
            definition_lifecycle: def_lifecycle,
        }
    } else {
        EvaluatedAttestation {
            status: "verified",
            stale: false,
            stale_after,
            warning: None,
            verdict_id,
            mismatch_code: None,
            definition_lifecycle: def_lifecycle,
        }
    }
}

/// Resolve computation IDs for `context_pack` into `(attested, unattested)`.
/// Enforces org and peer-restricted visibility identically to nonexistent IDs
/// (zero oracle leak) and never exposes `result_salt` or unverified `rows`.
pub fn resolve_pack_computations_with(
    conn: &rusqlite::Connection,
    scope: &ResolvedAttestationScope,
    computation_ids: &[String],
    eval_at: Timestamp,
    defs: &dyn DefinitionResolver,
) -> UaResult<(Vec<Value>, Vec<Value>)> {
    let mut seen = std::collections::HashSet::new();
    let mut attested = Vec::new();
    let mut unattested = Vec::new();
    for raw_id in computation_ids {
        let id = raw_id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        let rec = get_receipt(conn, &scope.org_id, id)?.filter(|r| caller_can_access_receipt(r, scope));
        let Some(rec) = rec else {
            unattested.push(json!({
                "computation_id": id,
                "metric": Value::Null,
                "status": "missing",
                "as_of": Value::Null,
            }));
            continue;
        };
        let verdicts = list_verdicts(conn, &scope.org_id, &rec.receipt_ulid)?;
        let eval = evaluate_receipt_attestation(&rec, &verdicts, eval_at, defs);
        if eval.status == "verified" || eval.status == "stale" {
            let rows = serde_json::from_str::<Value>(&rec.result_json).unwrap_or(Value::Null);
            let mut item = json!({
                "computation_id": rec.computation_id,
                "receipt_ulid": rec.receipt_ulid,
                "verdict_id": eval.verdict_id,
                "metric": rec.metric,
                "semantic_model": rec.semantic_model,
                "semantic_model_version": rec.semantic_model_version,
                "as_of": rec.as_of,
                "watermark": watermark_to_json(rec.watermark().as_ref()),
                "attestation_status": eval.status,
                "stale": eval.stale,
                "rows": rows,
            });
            if let Some(sa) = eval.stale_after {
                item["stale_after"] = json!(sa);
            }
            if let Some(w) = eval.warning {
                item["warning"] = json!(w);
            }
            if let Some(lc) = eval.definition_lifecycle {
                item["definition_lifecycle"] = json!(lc);
            }
            attested.push(item);
        } else {
            let mut item = json!({
                "computation_id": rec.computation_id,
                "metric": rec.metric,
                "status": eval.status,
                "as_of": rec.as_of,
            });
            if let Some(code) = eval.mismatch_code {
                item["mismatch_code"] = json!(code);
            }
            if let Some(lc) = eval.definition_lifecycle {
                item["definition_lifecycle"] = json!(lc);
            }
            unattested.push(item);
        }
    }
    Ok((attested, unattested))
}

/// Default `context_pack` computation resolver backed by [`StoreDefinitionResolver`].
pub fn resolve_pack_computations(
    conn: &rusqlite::Connection,
    scope: &ResolvedAttestationScope,
    computation_ids: &[String],
    eval_at: Timestamp,
) -> UaResult<(Vec<Value>, Vec<Value>)> {
    let defs = StoreDefinitionResolver::load_for_org(conn, &scope.org_id)?;
    resolve_pack_computations_with(conn, scope, computation_ids, eval_at, &defs)
}

fn verdict_event_to_json(ev: &Event) -> Value {
    let status = if ev.channel == CHANNEL_VERIFIED { "verified" } else { "failed" };
    json!({
        "verdict_id": ev.payload.get("verdict_id").cloned().unwrap_or(Value::Null),
        "verdict_ulid": ev.ulid,
        "verdict_seq": ev.seq,
        "verdict_entry_hash": ev.entry_hash,
        "computation_id": ev.payload.get("computation_id").cloned().unwrap_or(Value::Null),
        "receipt_ulid": ev.payload.get("receipt_ulid").cloned().unwrap_or(Value::Null),
        "receipt_entry_hash": ev.payload.get("receipt_entry_hash").cloned().unwrap_or(Value::Null),
        "status": status,
        "mismatch_code": ev.payload.get("mismatch_code").cloned().unwrap_or(Value::Null),
        "compiled_sql_sha256": ev.payload.get("compiled_sql_sha256").cloned().unwrap_or(Value::Null),
        "recompiled_sql_sha256": ev.payload.get("recompiled_sql_sha256").cloned().unwrap_or(Value::Null),
        "result_commitment": ev.payload.get("result_commitment").cloned().unwrap_or(Value::Null),
        "recomputed_result_commitment": ev.payload.get("recomputed_result_commitment").cloned().unwrap_or(Value::Null),
        "as_of": ev.payload.get("as_of").cloned().unwrap_or(Value::Null),
        "attested_at": ev.payload.get("attested_at").cloned().unwrap_or(Value::Null),
        "attester_version": ev.payload.get("attester_version").cloned().unwrap_or(Value::Null),
    })
}

fn persist_verdict(
    tx: &mut ua_store::db::WriteTx<'_>,
    receipt: &StoredComputationReceipt,
    verdict: &AttestationVerdict,
    attested_at: &str,
    originator: &str,
) -> UaResult<Event> {
    let verdict_id = Ulid::generate().to_string();
    record_verdict(
        tx,
        &NewComputationVerdict {
            verdict_id: &verdict_id,
            org_id: &receipt.org_id,
            computation_id: &receipt.computation_id,
            receipt_ulid: &receipt.receipt_ulid,
            receipt_entry_hash: &receipt.receipt_entry_hash,
            computation_sha256: &receipt.computation_sha256,
            semantic_model: &receipt.semantic_model,
            semantic_model_version: &receipt.semantic_model_version,
            runtime: &receipt.runtime,
            attester_version: verdict.attester_version,
            params_digest: &receipt.params_digest,
            compiled_sql_sha256: &receipt.compiled_sql_sha256,
            recompiled_sql_sha256: verdict.recompiled_sql_sha256.as_deref(),
            result_commitment: &receipt.result_commitment,
            recomputed_result_commitment: verdict.recomputed_result_commitment.as_deref(),
            mismatch_code: verdict.mismatch_code.map(|c| c.as_str()),
            as_of: &receipt.as_of,
            attested_at,
            originator,
        },
    )
}

/// Core helper exposed for unit/integration tests that inject a custom
/// [`DefinitionResolver`] (for example to exercise `stale_definition` or
/// `definition_not_found` deterministically).
pub async fn verify_computation_with(
    hub: &crate::Hub,
    caller_scope: ResolvedAttestationScope,
    originator: String,
    computation_id: String,
    strict_freshness: bool,
    defs: std::sync::Arc<dyn DefinitionResolver>,
) -> UaResult<Value> {
    let now: Timestamp = hub.cfg().clock.timestamp();
    let attested_at = format_ts(now);
    let org_id = caller_scope.org_id.clone();

    let (receipt, ledger_event) = hub
        .db()
        .read_async({
            let org_id = org_id.clone();
            let computation_id = computation_id.clone();
            move |conn| {
                let rec = get_receipt(conn, &org_id, &computation_id)?;
                let Some(rec) = rec else {
                    return Ok(None);
                };
                let ev = get_receipt_event(conn, &org_id, &rec.receipt_ulid)?;
                Ok(Some((rec, ev)))
            }
        })
        .await?
        .ok_or_else(|| UaError::not_found(format!("computation '{computation_id}' not found")))?;

    // Peer-restricted oracle guard: refuse peer restricted callers before
    // leaking rows or polluting another caller's receipt with failed verdicts.
    if !caller_can_access_receipt(&receipt, &caller_scope) {
        return Err(UaError::invalid_code(
            "scope_violation",
            format!("caller scope is not permitted to verify computation '{computation_id}'"),
        ));
    }

    let registry = AttesterRegistry::builtin();
    let attester = registry.get(&receipt.runtime)?.clone();
    let verdict = match ledger_event {
        None => AttestationVerdict::failed(
            ua_store::computation::ATTESTER_VERSION_SQLITE,
            attester::MismatchCode::TamperedReceipt,
            None,
            None,
        ),
        Some(ev) => {
            let rec_for_read = receipt.clone();
            let scope_for_read = caller_scope.clone();
            hub.db()
                .read_async(move |conn| {
                    let store = SqliteComputationStore::new(conn);
                    attester.attest(
                        &store,
                        defs.as_ref(),
                        &rec_for_read,
                        &ev,
                        &scope_for_read,
                        now,
                        strict_freshness,
                    )
                })
                .await?
        }
    };

    let definition_lifecycle = verdict.definition_lifecycle.clone();
    let verdict_ev = hub
        .db()
        .write_async(move |tx| persist_verdict(tx, &receipt, &verdict, &attested_at, &originator))
        .await?;

    let mut out = verdict_event_to_json(&verdict_ev);
    if let Some(lc) = definition_lifecycle {
        out["definition_lifecycle"] = json!(lc);
    }
    Ok(out)
}

async fn handle_computation_execute(ctx: ToolCtx, a: ComputationExecuteArgs) -> UaResult<Value> {
    let time_grain = a.time_grain.as_deref().map(parse_time_grain).transpose()?;
    let mut filters = Vec::new();
    for f in a.filters.unwrap_or_default() {
        filters.push(MetricFilter {
            dimension: f.dimension,
            op: parse_filter_op(&f.op)?,
            operand: f.operand,
        });
    }
    let verify_now = a.verify.unwrap_or(true);
    let base_req = MetricQueryRequest {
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

    let now = ctx.hub.cfg().clock.timestamp();
    let created_at = format_ts(now);
    let originator = ctx.caller.label.clone();

    // Validate definition, caller scope, and query parameters up front before
    // acquiring any write lock or generating salts.
    let summary = ctx
        .hub
        .db()
        .read_async({
            let cfg = ctx.hub.cfg().clone();
            let caller = ctx.caller.clone();
            let req = base_req.clone();
            move |conn| {
                let scope = metric_scope_on_conn(conn, &cfg, &caller)?;
                let summary = resolve_metric_for_org(
                    conn,
                    &scope.org_id,
                    &req.metric,
                    req.semantic_model_version.as_deref(),
                )?;
                let _preflight = compile_metric_for_org(conn, &req, &scope, now)?;
                Ok(summary)
            }
        })
        .await?;

    let computation_id = Ulid::generate().to_string();
    let source_query_id = format!("q_{}", Ulid::generate());
    let result_salt = generate_result_salt();

    // Path A (`docs/attested-computations.md` §3): attempt read + watermark capture inside
    // a single read snapshot transaction. If an in-flight `tool_calls` reservation
    // (`outcome = 'running'`) sits at or below the watermark in this org, `read_dataset_watermark`
    // returns `None` and we fall back to Path B (single write transaction, `watermark = null`,
    // `point_in_time = "created_at_snapshot"`) instead of promising replay.
    let path_a_exec = if summary.point_in_time == "append_only" {
        let req_read = base_req.clone();
        let cfg_read = ctx.hub.cfg().clone();
        let caller_read = ctx.caller.clone();
        let dataset = summary.dataset;
        ctx.hub
            .db()
            .read_mut_async(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
                let scope_read = metric_scope_on_conn(&tx, &cfg_read, &caller_read)?;
                let Some(wm) = read_dataset_watermark(&tx, &scope_read.org_id, dataset)? else {
                    return Ok(None);
                };
                let mut pinned = req_read;
                pinned.watermark = Some(wm);
                let compiled = compile_metric_for_org(&tx, &pinned, &scope_read, now)?;
                let out = run_compiled_metric_for_org(&tx, compiled)?;
                Ok(Some((out, scope_read)))
            })
            .await?
    } else {
        None
    };

    let (receipt, rows, truncated, is_stale, definition_lifecycle, verdict_ev) =
        if let Some((exec, scope_read)) = path_a_exec {
            let att_scope = attestation_scope_from_metric_scope(&scope_read);
            let rows_val = Value::Array(exec.rows.clone());
            let result_json = ua_core::canonical::to_string(&rows_val);
            let result_commitment = compute_result_commitment(&result_salt, &rows_val);
            let params_canonical_json = ua_core::canonical::to_string(&exec.compiled.params_canonical);
            let comp_sha_hex = strip_sha256_prefix(&exec.compiled.summary.computation_sha256).to_string();
            let is_stale = exec.compiled.stale;
            let def_lifecycle = exec.compiled.summary.lifecycle.clone();

            let receipt = ctx
                .hub
                .db()
                .write_async({
                    let computation_id = computation_id.clone();
                    let source_query_id = source_query_id.clone();
                    let org_id = scope_read.org_id.clone();
                    let created_at = created_at.clone();
                    let originator = originator.clone();
                    let result_salt = result_salt.clone();
                    let result_json = result_json.clone();
                    let result_commitment = result_commitment.clone();
                    let params_canonical_json = params_canonical_json.clone();
                    let comp_sha_hex = comp_sha_hex.clone();
                    let compiled = exec.compiled;
                    move |tx| {
                        record_receipt(
                            tx,
                            &NewComputationReceipt {
                                computation_id: &computation_id,
                                org_id: &org_id,
                                source_query_id: &source_query_id,
                                semantic_model: &compiled.summary.semantic_model,
                                semantic_model_version: &compiled.summary.semantic_model_version,
                                computation_sha256: &comp_sha_hex,
                                metric: &compiled.summary.name,
                                runtime: RUNTIME_SQLITE,
                                params_canonical_json: &params_canonical_json,
                                params_digest: &compiled.params_digest,
                                compiled_sql: &compiled.compiled_sql,
                                compiled_sql_sha256: &compiled.compiled_sql_sha256,
                                result_salt: &result_salt,
                                result_json: &result_json,
                                result_commitment: &result_commitment,
                                as_of: &compiled.as_of,
                                watermark: compiled.watermark.as_ref(),
                                scope_mode: compiled.scope_mode,
                                point_in_time: "append_only",
                                created_at: &created_at,
                                originator: &originator,
                            },
                        )
                    }
                })
                .await?;

            let verdict_ev = if verify_now {
                let reg = AttesterRegistry::builtin();
                let attester = reg.get(RUNTIME_SQLITE)?.clone();
                let rec_read = receipt.clone();
                let scope_ver = att_scope.clone();
                let verdict = ctx
                    .hub
                    .db()
                    .read_async(move |conn| {
                        let store = SqliteComputationStore::new(conn);
                        let defs = StoreDefinitionResolver::load_for_org(conn, &rec_read.org_id)?;
                        let ev = get_receipt_event(conn, &rec_read.org_id, &rec_read.receipt_ulid)?
                            .ok_or_else(|| {
                                UaError::internal("missing just-recorded computation receipt event")
                            })?;
                        attester.attest(&store, &defs, &rec_read, &ev, &scope_ver, now, false)
                    })
                    .await?;
                let rec_write = receipt.clone();
                let attested_at = created_at.clone();
                let orig = originator.clone();
                let ev = ctx
                    .hub
                    .db()
                    .write_async(move |tx| persist_verdict(tx, &rec_write, &verdict, &attested_at, &orig))
                    .await?;
                Some(ev)
            } else {
                None
            };

            (receipt, exec.rows, exec.truncated, is_stale, def_lifecycle, verdict_ev)
        } else {
            // Path B (`docs/attested-computations.md` §3): mutable-state datasets,
            // `cost_events`, or `tool_calls` while an in-flight `'running'` reservation
            // exists in the org. Re-computes caller scope (`holds_org_operator`) inside
            // the same `BEGIN IMMEDIATE` transaction so authorization and execution are
            // TOCTOU-free and no concurrent write can interleave before attestation.
            let req_write = base_req;
            let cfg_write = ctx.hub.cfg().clone();
            let caller_write = ctx.caller.clone();
            let computation_id_w = computation_id.clone();
            let source_query_id_w = source_query_id.clone();
            let created_at_w = created_at.clone();
            let originator_w = originator.clone();
            let result_salt_w = result_salt.clone();

            ctx.hub
                .db()
                .write_async(move |tx| {
                    let scope_write = metric_scope_on_conn(tx, &cfg_write, &caller_write)?;
                    let att_scope_write = attestation_scope_from_metric_scope(&scope_write);
                    let compiled = compile_metric_for_org(tx, &req_write, &scope_write, now)?;
                    let exec = run_compiled_metric_for_org(tx, compiled)?;
                    let rows_val = Value::Array(exec.rows.clone());
                    let result_json = ua_core::canonical::to_string(&rows_val);
                    let result_commitment = compute_result_commitment(&result_salt_w, &rows_val);
                    let params_canonical_json =
                        ua_core::canonical::to_string(&exec.compiled.params_canonical);
                    let comp_sha_hex =
                        strip_sha256_prefix(&exec.compiled.summary.computation_sha256).to_string();
                    let is_stale = exec.compiled.stale;
                    let def_lifecycle = exec.compiled.summary.lifecycle.clone();

                    let receipt = record_receipt(
                        tx,
                        &NewComputationReceipt {
                            computation_id: &computation_id_w,
                            org_id: &scope_write.org_id,
                            source_query_id: &source_query_id_w,
                            semantic_model: &exec.compiled.summary.semantic_model,
                            semantic_model_version: &exec.compiled.summary.semantic_model_version,
                            computation_sha256: &comp_sha_hex,
                            metric: &exec.compiled.summary.name,
                            runtime: RUNTIME_SQLITE,
                            params_canonical_json: &params_canonical_json,
                            params_digest: &exec.compiled.params_digest,
                            compiled_sql: &exec.compiled.compiled_sql,
                            compiled_sql_sha256: &exec.compiled.compiled_sql_sha256,
                            result_salt: &result_salt_w,
                            result_json: &result_json,
                            result_commitment: &result_commitment,
                            as_of: &exec.compiled.as_of,
                            watermark: None,
                            scope_mode: exec.compiled.scope_mode,
                            point_in_time: "created_at_snapshot",
                            created_at: &created_at_w,
                            originator: &originator_w,
                        },
                    )?;

                    let verdict_ev = if verify_now {
                        let reg = AttesterRegistry::builtin();
                        let attester = reg.get(RUNTIME_SQLITE)?;
                        let verdict = {
                            let store = SqliteComputationStore::new(tx);
                            let defs = StoreDefinitionResolver::load_for_org(tx, &receipt.org_id)?;
                            let ev = get_receipt_event(tx, &receipt.org_id, &receipt.receipt_ulid)?
                                .ok_or_else(|| {
                                    UaError::internal("missing just-recorded computation receipt event")
                                })?;
                            attester.attest(&store, &defs, &receipt, &ev, &att_scope_write, now, false)?
                        };
                        Some(persist_verdict(tx, &receipt, &verdict, &created_at_w, &originator_w)?)
                    } else {
                        None
                    };

                    Ok((receipt, exec.rows, exec.truncated, is_stale, def_lifecycle, verdict_ev))
                })
                .await?
        };

    let attestation_status = match &verdict_ev {
        None => "pending",
        Some(ev) if ev.channel == CHANNEL_VERIFIED => "verified",
        Some(_) => "failed",
    };

    Ok(json!({
        "computation_id": receipt.computation_id,
        "source_query_id": receipt.source_query_id,
        "receipt_ulid": receipt.receipt_ulid,
        "receipt_seq": receipt.receipt_seq,
        "receipt_entry_hash": receipt.receipt_entry_hash,
        "semantic_model": receipt.semantic_model,
        "semantic_model_version": receipt.semantic_model_version,
        "computation_sha256": receipt.computation_sha256,
        "metric": receipt.metric,
        "runtime": receipt.runtime,
        "as_of": receipt.as_of,
        "scope_mode": receipt.scope_mode,
        "point_in_time": receipt.point_in_time,
        "watermark": watermark_to_json(receipt.watermark().as_ref()),
        "compiled_sql": receipt.compiled_sql,
        "compiled_sql_sha256": receipt.compiled_sql_sha256,
        "params_digest": receipt.params_digest,
        "result_commitment": receipt.result_commitment,
        "rows": rows,
        "truncated": truncated,
        "stale": is_stale,
        "definition_lifecycle": definition_lifecycle,
        "attestation_status": attestation_status,
        "verdict": verdict_ev.as_ref().map(verdict_event_to_json),
    }))
}

async fn handle_computation_verify(ctx: ToolCtx, a: ComputationVerifyArgs) -> UaResult<Value> {
    let cfg = ctx.hub.cfg().clone();
    let caller = ctx.caller.clone();
    let (att_scope, defs) = ctx
        .hub
        .db()
        .read_async(move |conn| {
            let scope = metric_scope_on_conn(conn, &cfg, &caller)?;
            let defs = StoreDefinitionResolver::load_for_org(conn, &scope.org_id)?;
            Ok((attestation_scope_from_metric_scope(&scope), defs))
        })
        .await?;
    verify_computation_with(
        &ctx.hub,
        att_scope,
        ctx.caller.label.clone(),
        a.computation_id,
        a.strict_freshness,
        std::sync::Arc::new(defs),
    )
    .await
}

async fn handle_computation_get(ctx: ToolCtx, a: ComputationGetArgs) -> UaResult<Value> {
    let cfg = ctx.hub.cfg().clone();
    let caller = ctx.caller.clone();
    let computation_id = a.computation_id;
    let include_rows = a.include_rows.unwrap_or(true);
    let eval_at = ctx.hub.cfg().clock.timestamp();

    let (receipt, verdicts, eval) = ctx
        .hub
        .db()
        .read_async({
            let computation_id = computation_id.clone();
            move |conn| {
                let scope = metric_scope_on_conn(conn, &cfg, &caller)?;
                let att_scope = attestation_scope_from_metric_scope(&scope);
                let Some(rec) = get_receipt(conn, &att_scope.org_id, &computation_id)? else {
                    return Ok(None);
                };
                if !caller_can_access_receipt(&rec, &att_scope) {
                    return Ok(None);
                }
                let vs = list_verdicts(conn, &att_scope.org_id, &rec.receipt_ulid)?;
                let defs = StoreDefinitionResolver::load_for_org(conn, &att_scope.org_id)?;
                let eval = evaluate_receipt_attestation(&rec, &vs, eval_at, &defs);
                Ok(Some((rec, vs, eval)))
            }
        })
        .await?
        .ok_or_else(|| UaError::not_found(format!("computation '{computation_id}' not found")))?;

    let verdict_values: Vec<Value> = verdicts.iter().map(verdict_event_to_json).collect();
    let latest_verdict = verdict_values.last().cloned().unwrap_or(Value::Null);
    let params_canonical: Value = serde_json::from_str(&receipt.params_canonical_json).unwrap_or(Value::Null);
    let rows = if include_rows {
        Some(serde_json::from_str::<Value>(&receipt.result_json).unwrap_or(Value::Null))
    } else {
        None
    };

    // Never expose `result_salt` in tool responses.
    Ok(json!({
        "computation_id": receipt.computation_id,
        "source_query_id": receipt.source_query_id,
        "receipt_ulid": receipt.receipt_ulid,
        "receipt_seq": receipt.receipt_seq,
        "receipt_entry_hash": receipt.receipt_entry_hash,
        "semantic_model": receipt.semantic_model,
        "semantic_model_version": receipt.semantic_model_version,
        "computation_sha256": receipt.computation_sha256,
        "metric": receipt.metric,
        "runtime": receipt.runtime,
        "as_of": receipt.as_of,
        "scope_mode": receipt.scope_mode,
        "point_in_time": receipt.point_in_time,
        "watermark": watermark_to_json(receipt.watermark().as_ref()),
        "compiled_sql": receipt.compiled_sql,
        "compiled_sql_sha256": receipt.compiled_sql_sha256,
        "params_canonical": params_canonical,
        "params_digest": receipt.params_digest,
        "result_commitment": receipt.result_commitment,
        "created_at": receipt.created_at,
        "rows": rows,
        "attestation_status": eval.status,
        "stale": eval.stale,
        "stale_after": eval.stale_after,
        "warning": eval.warning,
        "mismatch_code": eval.mismatch_code,
        "definition_lifecycle": eval.definition_lifecycle,
        "latest_verdict": latest_verdict,
        "verdicts": verdict_values,
    }))
}

async fn handle_computation_list(ctx: ToolCtx, a: ComputationListArgs) -> UaResult<Value> {
    let cfg = ctx.hub.cfg().clone();
    let caller = ctx.caller.clone();
    let limit = a.limit.unwrap_or(50).clamp(1, 200);
    let metric = a.metric;
    let eval_at = ctx.hub.cfg().clock.timestamp();

    let rows = ctx
        .hub
        .db()
        .read_async(move |conn| {
            let scope = metric_scope_on_conn(conn, &cfg, &caller)?;
            let att_scope = attestation_scope_from_metric_scope(&scope);
            let org_id = att_scope.org_id.clone();
            let defs = StoreDefinitionResolver::load_for_org(conn, &org_id)?;
            // Keyset-paginate org receipts in Rust and filter by caller visibility
            // (never filter by caller in SQL per `label_key_guard.rs`) until we collect
            // `limit` visible rows or exhaust the org's receipts.
            let page_size = (limit * 2).clamp(32, 200);
            let mut cursor: Option<(String, String)> = None;
            let mut out = Vec::with_capacity(limit);
            loop {
                let before = cursor.as_ref().map(|(ts, id)| (ts.as_str(), id.as_str()));
                let page = list_receipts_page(conn, &org_id, metric.as_deref(), before, page_size)?;
                if page.is_empty() {
                    break;
                }
                let full_page = page.len() == page_size;
                let last_key = page.last().map(|r| (r.created_at.clone(), r.computation_id.clone()));
                for rec in page {
                    if !caller_can_access_receipt(&rec, &att_scope) {
                        continue;
                    }
                    let verdicts = list_verdicts(conn, &org_id, &rec.receipt_ulid)?;
                    let eval = evaluate_receipt_attestation(&rec, &verdicts, eval_at, &defs);
                    out.push(json!({
                        "computation_id": rec.computation_id,
                        "source_query_id": rec.source_query_id,
                        "receipt_ulid": rec.receipt_ulid,
                        "receipt_seq": rec.receipt_seq,
                        "semantic_model": rec.semantic_model,
                        "semantic_model_version": rec.semantic_model_version,
                        "computation_sha256": rec.computation_sha256,
                        "metric": rec.metric,
                        "runtime": rec.runtime,
                        "as_of": rec.as_of,
                        "scope_mode": rec.scope_mode,
                        "point_in_time": rec.point_in_time,
                        "watermark": watermark_to_json(rec.watermark().as_ref()),
                        "result_commitment": rec.result_commitment,
                        "created_at": rec.created_at,
                        "attestation_status": eval.status,
                        "stale": eval.stale,
                        "stale_after": eval.stale_after,
                        "warning": eval.warning,
                        "latest_verdict_id": eval.verdict_id,
                        "mismatch_code": eval.mismatch_code,
                        "definition_lifecycle": eval.definition_lifecycle,
                    }));
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
                if !full_page {
                    break;
                }
                cursor = last_key;
            }
            Ok(out)
        })
        .await?;

    Ok(json!({
        "computations": rows,
        "count": rows.len(),
    }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "computation_execute",
            "Execute a registered declarative metric, record a hash-chained computation receipt with salted result commitment, and optionally run deterministic attestation.",
            handle_computation_execute,
        )
        .family("observability")
        .reusable_pass_allowed()
        .task_eligible(),
    );
    r.add(
        tool(
            "computation_verify",
            "Deterministically re-derive SQL and re-execute a stored computation receipt, recording an agent.computation.verified or agent.computation.failed verdict.",
            handle_computation_verify,
        )
        .family("observability"),
    );
    r.add(
        tool(
            "computation_get",
            "Inspect one attested computation receipt and its verdict history within the caller's organization and visibility scope.",
            handle_computation_get,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "computation_list",
            "List attested computation receipts and their latest attestation status within the caller's organization and visibility scope.",
            handle_computation_list,
        )
        .family("observability")
        .read_only(),
    );
}
