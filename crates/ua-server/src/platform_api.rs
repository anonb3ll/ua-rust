//! The platform routes of the TypeScript SDK (`ControlCenterClient`): runs,
//! the platform object model and evidence, with the Python hub's paths and
//! shapes, each mapped onto one registered tool.
//!
//! | Route | Tool |
//! |---|---|
//! | `GET  /api/runs` | `run_list` (SDK kinds unless `kind` says otherwise) |
//! | `GET  /api/runs/{run_id}` | `run_get` (SDK kinds unless `kind` says otherwise) |
//! | `GET  /api/costs` | `cost_rollup` (read-only spend rollups by org/agent/task/session/run/provider/model/billing) |
//! | `GET  /api/platform/manifest` | `platform_manifest` |
//! | `GET  /api/platform/objects/{kind}` | `platform_object_get` (collection kinds) |
//! | `GET  /api/platform/objects/{kind}/{id}` | `platform_object_get` |
//! | `GET  /api/platform/provenance-graph` | `event_log_query` (derived read-only graph over `evidence_report`) |
//! | `GET  /api/evidence` | `evidence_report` (JSON only) |
//! | `POST /api/evidence` | `evidence_append` (201; 200 for a deduplicated repeat; 202 while an approval is pending) |
//!
//! `GET /api/runs` without `kind` lists `dispatch` and `session` runs: the
//! SDK's `Run` schema accepts only those kinds (and `selfpickup`, which this
//! hub does not record), so the other stores are opt-in with `kind=workflow`,
//! `kind=node` or `kind=all`. `GET /api/runs/{id}` looks in the same kinds:
//! a workflow run or node item id is 404 there unless `kind` names its kind
//! (or `all`), so `getRun` never receives a row its schema rejects.
//!
//! Not built: other `/api/platform/*` views and the evidence export
//! (`/api/evidence/export`) answer `501`. Work products are not ported pending
//! an explicit product decision; `/api/work-products*` answers `501` and says
//! so.
//!
//! Every route is behind the same middleware as the rest of `/api` (bearer or
//! session cookie, host check, cross-site and CSRF checks on writes) and
//! every read and write goes through [`ua_tools::Registry::call`] with the
//! request's caller: profile, policy, approval gate and telemetry apply.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use serde_json::{Map, Value, json};
use ua_core::identity::Transport;
use ua_core::{Caller, UaError};
use ua_tools::families::provenance_graph::{
    DEADLINE_REASON_CODE as PROVENANCE_DEADLINE_REASON_CODE, MAX_LIMIT as PROVENANCE_MAX_LIMIT,
    ProvenanceQuery, RELEASE_MAX_TASK_IDS, query_provenance_graph,
};
use ua_tools::families::runs::{KINDS, SDK_KINDS};

use crate::AppState;
use crate::auth::{AuthIdentity, caller_for, session_key};
use crate::compat_api::{not_built, object_body, pending, tool_err};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/runs", get(runs))
        .route("/api/runs/{run_id}", get(run_detail))
        .route("/api/costs", get(costs))
        .route("/api/platform/manifest", get(manifest))
        .route("/api/platform/objects/{kind}", get(object_collection))
        .route("/api/platform/objects/{kind}/{id}", get(object))
        .route("/api/platform/provenance-graph", get(provenance_graph))
        .route("/api/platform/{*rest}", any(|| async { not_built("platform", "other platform views") }))
        .route("/api/evidence", get(evidence_report).post(evidence_append))
        .route("/api/evidence/{*rest}", any(|| async { not_built("evidence", "the evidence export") }))
        .route("/api/work-products", any(|| async { not_ported() }))
        .route("/api/work-products/{*rest}", any(|| async { not_ported() }))
}

/// Work products are not part of this hub until a product decision says
/// otherwise.
fn not_ported() -> Response {
    let body = json!({
        "error": "not_implemented",
        "capability": "work_products",
        "message": "work products (submit, review and release) are not ported to this hub pending a \
                    product decision; use the Python hub for them",
    });
    (StatusCode::NOT_IMPLEMENTED, Json(body)).into_response()
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn caller(state: &AppState, id: &AuthIdentity, headers: &HeaderMap) -> Caller {
    caller_for(state, id, session_key(headers), Transport::Http)
}

async fn call(state: &AppState, caller: &Caller, tool: &str, args: Value) -> Result<Value, Box<Response>> {
    match state.registry.call(&state.hub, caller, tool, args.clone()).await {
        Ok(v) => Ok(v),
        Err(UaError::ApprovalRequired { approval_id, .. }) => Err(Box::new(pending(approval_id, tool, args))),
        Err(e) => Err(Box::new(tool_err(&e))),
    }
}

/// A positive integer query parameter, `Ok(None)` when absent or empty.
fn int_param(q: &HashMap<String, String>, name: &str) -> Result<Option<i64>, Box<Response>> {
    match q.get(name).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if n > 0 => Ok(Some(n)),
            _ => Err(Box::new(err(StatusCode::BAD_REQUEST, format!("{name} must be a positive integer")))),
        },
    }
}

fn text_param(q: &HashMap<String, String>, name: &str) -> Option<String> {
    q.get(name).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Runs

/// The run kinds a `kind` query parameter selects: the SDK's kinds when it
/// is absent.
fn route_kinds(q: &HashMap<String, String>) -> Result<Vec<&'static str>, Box<Response>> {
    Ok(match text_param(q, "kind").as_deref() {
        None => SDK_KINDS.to_vec(),
        Some("all") => KINDS.to_vec(),
        // The SDK names it; this hub records no self-pickup runs.
        Some("selfpickup") => vec!["selfpickup"],
        Some(k) => match KINDS.iter().find(|x| **x == k) {
            Some(x) => vec![*x],
            None => {
                return Err(Box::new(err(
                    StatusCode::BAD_REQUEST,
                    "kind must be dispatch, selfpickup, session, workflow, node or all",
                )));
            }
        },
    })
}

async fn runs(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let kinds = match route_kinds(&q) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    let task_id = match int_param(&q, "task_id") {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let limit = match int_param(&q, "limit") {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let mut args = json!({ "kinds": kinds });
    if let Some(a) = text_param(&q, "agent") {
        args["agent"] = json!(a);
    }
    if let Some(t) = task_id {
        args["task_id"] = json!(t);
    }
    if let Some(l) = limit {
        args["limit"] = json!(l);
    }
    if let Some(c) = text_param(&q, "cursor") {
        args["cursor"] = json!(c);
    }
    let caller = caller(&state, &id, &headers);
    match call(&state, &caller, "run_list", args).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => *r,
    }
}

async fn run_detail(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let kinds = match route_kinds(&q) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    let caller = caller(&state, &id, &headers);
    let args = json!({ "run_id": run_id, "kinds": kinds });
    match state.registry.call(&state.hub, &caller, "run_get", args.clone()).await {
        Ok(v) => Json(v).into_response(),
        Err(UaError::NotFound(_)) => err(StatusCode::NOT_FOUND, "unknown run"),
        Err(UaError::ApprovalRequired { approval_id, tool }) => pending(approval_id, &tool, args),
        Err(e) => tool_err(&e),
    }
}

// ---------------------------------------------------------------------------
// Platform objects

async fn manifest(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
) -> Response {
    let caller = caller(&state, &id, &headers);
    match call(&state, &caller, "platform_manifest", json!({})).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => *r,
    }
}

async fn read_object(state: &AppState, caller: &Caller, kind: String, object_id: Option<String>) -> Response {
    let mut args = json!({ "kind": kind });
    if let Some(i) = object_id {
        args["id"] = json!(i);
    }
    match call(state, caller, "platform_object_get", args).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => *r,
    }
}

async fn object_collection(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Path(kind): Path<String>,
) -> Response {
    let caller = caller(&state, &id, &headers);
    read_object(&state, &caller, kind, None).await
}

async fn object(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Path((kind, object_id)): Path<(String, String)>,
) -> Response {
    let caller = caller(&state, &id, &headers);
    read_object(&state, &caller, kind, Some(object_id)).await
}

const TASK_SCOPE_PARAMS: [&str; 7] = ["task_id", "project_id", "since", "until", "agent", "pr", "limit"];
const BY_HUMAN_PARAMS: [&str; 5] = ["query", "human", "since", "until", "limit"];
const BY_RELEASE_PARAMS: [&str; 3] = ["query", "task_id", "task_ids"];

fn reject_disallowed_params(
    q: &HashMap<String, String>,
    mode: &str,
    allowed: &[&str],
) -> Result<(), Box<Response>> {
    let mut disallowed: Vec<&str> = q.keys().map(String::as_str).filter(|k| !allowed.contains(k)).collect();
    if !disallowed.is_empty() {
        disallowed.sort();
        return Err(Box::new(err(
            StatusCode::BAD_REQUEST,
            format!("disallowed or unknown parameter(s) for {mode}: {}", disallowed.join(", ")),
        )));
    }
    Ok(())
}

fn parse_int_list(q: &HashMap<String, String>, name: &str) -> Result<Option<Vec<i64>>, Box<Response>> {
    let Some(raw) = q.get(name).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut ids = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(Box::new(err(
                StatusCode::BAD_REQUEST,
                format!("{name} must be a comma-separated list of positive integers"),
            )));
        }
        match trimmed.parse::<i64>() {
            Ok(n) if n > 0 => ids.push(n),
            _ => {
                return Err(Box::new(err(
                    StatusCode::BAD_REQUEST,
                    format!("{name} must be a comma-separated list of positive integers"),
                )));
            }
        }
    }
    if ids.len() > RELEASE_MAX_TASK_IDS {
        return Err(Box::new(err(
            StatusCode::BAD_REQUEST,
            format!("{name} accepts at most {RELEASE_MAX_TASK_IDS} task ids"),
        )));
    }
    Ok(Some(ids))
}

fn parse_provenance_query(q: &HashMap<String, String>) -> Result<(ProvenanceQuery, Value), Box<Response>> {
    let mut gate_args = Map::new();
    let query = match q.get("query").map(|s| s.trim()) {
        None => {
            reject_disallowed_params(q, "task_scope", &TASK_SCOPE_PARAMS)?;
            let task_id = int_param(q, "task_id")?;
            let project_id = int_param(q, "project_id")?;
            let limit = int_param(q, "limit")?;
            let since = text_param(q, "since");
            let until = text_param(q, "until");
            let agent = text_param(q, "agent");
            let pr = text_param(q, "pr");
            if let Some(ref s) = since {
                gate_args.insert("since".into(), json!(s));
            }
            if let Some(l) = limit {
                gate_args.insert("limit".into(), json!(l.clamp(1, PROVENANCE_MAX_LIMIT) as usize));
            }
            ProvenanceQuery::TaskScope { task_id, project_id, since, until, agent, pr, limit }
        }
        Some("by_human") => {
            reject_disallowed_params(q, "by_human", &BY_HUMAN_PARAMS)?;
            let Some(human) = text_param(q, "human") else {
                return Err(Box::new(err(StatusCode::BAD_REQUEST, "query=by_human requires human")));
            };
            let limit = int_param(q, "limit")?;
            let since = text_param(q, "since");
            let until = text_param(q, "until");
            if let Some(ref s) = since {
                gate_args.insert("since".into(), json!(s));
            }
            if let Some(l) = limit {
                gate_args.insert("limit".into(), json!(l.clamp(1, PROVENANCE_MAX_LIMIT) as usize));
            }
            ProvenanceQuery::ByHuman { human, since, until, limit }
        }
        Some("by_release") => {
            reject_disallowed_params(q, "by_release", &BY_RELEASE_PARAMS)?;
            let task_id = int_param(q, "task_id")?;
            let task_ids = parse_int_list(q, "task_ids")?;
            let mut ids = task_ids.unwrap_or_default();
            if let Some(tid) = task_id {
                ids.push(tid);
            }
            if ids.is_empty() {
                return Err(Box::new(err(
                    StatusCode::BAD_REQUEST,
                    "query=by_release requires task_id or task_ids",
                )));
            }
            if ids.len() > RELEASE_MAX_TASK_IDS {
                return Err(Box::new(err(
                    StatusCode::BAD_REQUEST,
                    format!("query=by_release accepts at most {RELEASE_MAX_TASK_IDS} task ids"),
                )));
            }
            ProvenanceQuery::ByRelease { task_ids: ids }
        }
        Some(other) => {
            return Err(Box::new(err(
                StatusCode::BAD_REQUEST,
                format!("unknown provenance graph query: {other:?}"),
            )));
        }
    };
    Ok((query, Value::Object(gate_args)))
}

fn provenance_graph_error_response(e: &UaError) -> Response {
    if e.reason_code() == Some(PROVENANCE_DEADLINE_REASON_CODE) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": e.to_string(),
                "code": PROVENANCE_DEADLINE_REASON_CODE,
                "reason_code": PROVENANCE_DEADLINE_REASON_CODE,
            })),
        )
            .into_response();
    }
    tool_err(e)
}

async fn provenance_graph(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (parsed, gate_args) = match parse_provenance_query(&q) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let caller = caller(&state, &id, &headers);
    let hub = state.hub.clone();
    let res = ua_tools::grant::scope(
        id.grant.clone(),
        state.registry.run_read(&state.hub, &caller, "event_log_query", gate_args, move |c, _| async move {
            query_provenance_graph(&hub, &c, parsed).await
        }),
    )
    .await;
    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => provenance_graph_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Evidence

/// Query parameters `GET /api/evidence` passes to `evidence_report`.
const REPORT_TEXT: [&str; 6] = ["since", "until", "agent", "project", "pr", "item"];

/// `GET /api/costs`: read-only cost rollup via the governed `cost_rollup` tool.
/// Accepts optional `group_by` (`org`, `agent`, `task`, `session`, `run`,
/// `provider`, `model`, `billing`), `since`, `until` (RFC 3339), `task_id`, and
/// `include_descendants` (`true`/`false`).
async fn costs(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut args = Map::new();
    for k in ["group_by", "since", "until"] {
        if let Some(v) = text_param(&q, k) {
            args.insert(k.into(), json!(v));
        }
    }
    if let Some(raw) = text_param(&q, "task_id") {
        let Ok(tid) = raw.parse::<i64>() else {
            return err(StatusCode::BAD_REQUEST, format!("task_id must be an integer; got {raw:?}"));
        };
        args.insert("task_id".into(), json!(tid));
    }
    if let Some(raw) = text_param(&q, "include_descendants") {
        let parsed = match raw.to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                return err(
                    StatusCode::BAD_REQUEST,
                    format!("include_descendants must be true or false; got {raw:?}"),
                );
            }
        };
        args.insert("include_descendants".into(), json!(parsed));
    }
    let caller = caller(&state, &id, &headers);
    let res =
        ua_tools::grant::scope(id.grant.clone(), call(&state, &caller, "cost_rollup", Value::Object(args)))
            .await;
    match res {
        Ok(v) => Json(v).into_response(),
        Err(r) => *r,
    }
}

async fn evidence_report(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Some(f) = text_param(&q, "format")
        && !f.eq_ignore_ascii_case("json")
    {
        return err(
            StatusCode::BAD_REQUEST,
            "this hub serves the evidence report as JSON only (format=json)",
        );
    }
    if q.contains_key("cursor") {
        return err(StatusCode::BAD_REQUEST, "cursor paging is not supported by this hub's evidence report");
    }
    let mut args = Map::new();
    let task = q.get("task_id").or_else(|| q.get("task")).map(|s| s.trim()).filter(|s| !s.is_empty());
    if let Some(raw) = task {
        match raw.parse::<i64>() {
            Ok(n) if n > 0 => {
                args.insert("task_id".into(), json!(n));
            }
            _ => return err(StatusCode::BAD_REQUEST, format!("invalid task_id: {raw:?}")),
        }
    }
    for k in ["project_id", "limit"] {
        match int_param(&q, k) {
            Ok(Some(n)) => {
                args.insert(k.into(), json!(n));
            }
            Ok(None) => {}
            Err(r) => return *r,
        }
    }
    for k in REPORT_TEXT {
        if let Some(v) = text_param(&q, k) {
            args.insert(k.into(), json!(v));
        }
    }
    let caller = caller(&state, &id, &headers);
    match call(&state, &caller, "evidence_report", Value::Object(args)).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => *r,
    }
}

async fn evidence_append(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !id.verified {
        return err(StatusCode::UNAUTHORIZED, "authenticated identity required");
    }
    let body = match object_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let mut unknown: Vec<&str> = body
        .keys()
        .map(String::as_str)
        .filter(|k| !["channel", "payload", "dedupe_key"].contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return err(StatusCode::BAD_REQUEST, format!("unknown evidence field(s): {}", unknown.join(", ")));
    }
    if !body.get("channel").and_then(Value::as_str).is_some_and(|c| c.starts_with("sdk.")) {
        return err(StatusCode::BAD_REQUEST, "channel must use the sdk. namespace");
    }
    if !body.get("payload").is_some_and(Value::is_object) {
        return err(StatusCode::BAD_REQUEST, "payload must be a JSON object");
    }
    let mut args = body;
    if args.get("dedupe_key").is_some_and(Value::is_null) {
        args.remove("dedupe_key");
    }
    let caller = caller(&state, &id, &headers);
    match call(&state, &caller, "evidence_append", Value::Object(args)).await {
        Ok(v) => {
            let status = if v["inserted"] == json!(true) { StatusCode::CREATED } else { StatusCode::OK };
            (status, Json(v)).into_response()
        }
        Err(r) => *r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn provenance_graph_deadline_maps_to_503_with_reason_code() {
        let err = UaError::invalid_code(
            PROVENANCE_DEADLINE_REASON_CODE,
            "provenance graph query exceeded wall-clock deadline",
        );
        let resp = provenance_graph_error_response(&err);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["code"], PROVENANCE_DEADLINE_REASON_CODE);
        assert_eq!(body["reason_code"], PROVENANCE_DEADLINE_REASON_CODE);
    }
}
