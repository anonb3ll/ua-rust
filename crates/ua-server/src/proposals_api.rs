//! Proposal routes of the Python hub's Control Center, read by operator
//! scripts that build a register of open proposals.
//!
//! | Route | Tool or disposition |
//! |---|---|
//! | `GET /api/work-proposals` | `coordination_manage` (`work_proposal_list`; query `status`, `proposer`, `limit`) |
//! | `GET /api/work-proposals/{proposal_id}` | `coordination_manage` (`work_proposal_get`) |
//! | `/api/org-proposals`, `/api/org-proposals/*` | `501`: `org_proposal` is deferred |
//! | `/api/proposals`, `/api/proposals/*` | `501`: the reader of pending learning proposals is deferred |
//!
//! The two work-proposal reads keep the Python request and response shapes:
//! the body is the tool's result (`{proposals}` and `{proposal}`), an unknown
//! query parameter is a `400`, and an unknown proposal is a `404`. They run
//! through [`ua_tools::Registry::call`] with the request's caller, so the
//! profile, the policy file, the organization fence and telemetry apply as
//! they do to the MCP call. Deciding a proposal stays on the tool
//! (`work_proposal_decide`, verified humans only).
//!
//! The deferred routes answer `501` with `{"error": "not_implemented",
//! "capability", "message"}` naming the disposition in `docs/parity.md` and
//! what to use meanwhile, so a client sees why rather than a `404`.
//!
//! Every route is behind the same middleware as the rest of `/api` (bearer or
//! session cookie, host check, cross-site and CSRF checks on writes).

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use serde_json::{Map, Value, json};
use ua_core::identity::Transport;
use ua_core::{Caller, UaError};

use crate::AppState;
use crate::auth::{AuthIdentity, caller_for, session_key};
use crate::compat_api::{pending, tool_err};

/// Longest proposal id the detail route accepts, as in the Python route.
const MAX_PROPOSAL_ID: usize = 64;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/work-proposals", get(work_proposal_list))
        .route("/api/work-proposals/{proposal_id}", get(work_proposal_get))
        .route("/api/org-proposals", any(|| async { org_proposals_deferred() }))
        .route("/api/org-proposals/{*rest}", any(|| async { org_proposals_deferred() }))
        .route("/api/proposals", any(|| async { learning_proposals_deferred() }))
        .route("/api/proposals/{*rest}", any(|| async { learning_proposals_deferred() }))
}

fn deferred(capability: &str, message: &str) -> Response {
    let body = json!({ "error": "not_implemented", "capability": capability, "message": message });
    (StatusCode::NOT_IMPLEMENTED, Json(body)).into_response()
}

fn org_proposals_deferred() -> Response {
    deferred(
        "org_proposals",
        "self-organization proposals (org_proposal) are deferred in this hub: docs/parity.md records the \
         disposition, which waits for a maintainer decision between a port and a merge into work \
         proposals. Work proposals are served at /api/work-proposals.",
    )
}

fn learning_proposals_deferred() -> Response {
    deferred(
        "learning_proposals",
        "the list of pending learning proposals is deferred in this hub (docs/parity.md). \
         propose_session_learnings files each proposal as a note in the vault inbox; read them with \
         vault_list and vault_read. Work proposals are served at /api/work-proposals.",
    )
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn caller(state: &AppState, id: &AuthIdentity, headers: &HeaderMap) -> Caller {
    caller_for(state, id, session_key(headers), Transport::Http)
}

/// Run one `coordination_manage` action with the request's caller.
async fn manage(state: &AppState, caller: &Caller, action: &str, params: Map<String, Value>) -> Response {
    let args = json!({ "action": action, "params": Value::Object(params) });
    match state.registry.call(&state.hub, caller, "coordination_manage", args.clone()).await {
        Ok(v) => Json(v).into_response(),
        Err(UaError::ApprovalRequired { approval_id, tool }) => pending(approval_id, &tool, args),
        Err(e) => tool_err(&e),
    }
}

/// `GET /api/work-proposals`: newest first. `status` and `proposer` filter;
/// `limit` is 1-200 (the tool's bounds). An unknown or repeated parameter is
/// a `400`.
async fn work_proposal_list(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<Vec<(String, String)>>,
) -> Response {
    let mut params = Map::new();
    let mut unknown: Vec<&str> = Vec::new();
    for (k, v) in &q {
        if !["status", "proposer", "limit"].contains(&k.as_str()) {
            unknown.push(k.as_str());
            continue;
        }
        if params.contains_key(k) {
            return err(StatusCode::BAD_REQUEST, format!("duplicate {k} query parameter"));
        }
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        let value = if k == "limit" {
            match v.parse::<i64>() {
                Ok(n) => json!(n),
                Err(_) => return err(StatusCode::BAD_REQUEST, "limit must be an integer"),
            }
        } else {
            json!(v)
        };
        params.insert(k.clone(), value);
    }
    if !unknown.is_empty() {
        unknown.sort_unstable();
        unknown.dedup();
        return err(
            StatusCode::BAD_REQUEST,
            format!("unknown work-proposal query parameter(s): {}", unknown.join(", ")),
        );
    }
    let caller = caller(&state, &id, &headers);
    manage(&state, &caller, "work_proposal_list", params).await
}

/// `GET /api/work-proposals/{proposal_id}`: one proposal with its items. The
/// route takes no query parameters.
async fn work_proposal_get(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
    Query(q): Query<Vec<(String, String)>>,
) -> Response {
    if !q.is_empty() {
        return err(StatusCode::BAD_REQUEST, "this route takes no query parameters");
    }
    if proposal_id.chars().count() > MAX_PROPOSAL_ID {
        return err(
            StatusCode::BAD_REQUEST,
            format!("proposal_id is longer than {MAX_PROPOSAL_ID} characters"),
        );
    }
    let caller = caller(&state, &id, &headers);
    let mut params = Map::new();
    params.insert("proposal_id".into(), json!(proposal_id));
    manage(&state, &caller, "work_proposal_get", params).await
}
