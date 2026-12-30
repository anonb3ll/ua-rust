//! HTTP/JSON API.
//!
//! - `GET  /healthz`                 liveness, no auth
//! - `GET  /readyz`                  readiness (shutdown drain + store probe), no auth
//! - `GET  /api/whoami`              the verified caller and profile
//! - `GET  /api/tools`               tools visible to the caller
//! - `POST /api/tools/{name}`        call a tool with a JSON arguments body
//! - `GET  /api/events/stream`       ledger events as server-sent events (scoped, resumable)

use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::UaError;
use ua_core::identity::Transport;
use ua_tools::families::events::{EventScope, labelled};
use ua_tools::grant::{self, GrantBinding};

use crate::AppState;
use crate::auth::{AuthIdentity, caller_for, session_key};
use crate::events::{self, StreamItem};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/whoami", get(whoami))
        .route("/api/tools", get(list_tools))
        .route("/api/tools/{name}", post(call_tool))
        .route("/api/events/stream", get(event_stream))
        .route("/api/llm/v1/chat/completions", post(retired_broker))
        .route("/api/session-capture", post(retired_session_capture))
}

/// One-release migration response (#3098). Never extract or forward the prompt.
async fn retired_broker() -> Response {
    retired_route("The hub makes no model calls. Call your provider directly from your agent.")
}

/// Retired legacy session-capture endpoint (#3261). Never extract or forward the
/// transcript; returning 404 lets bearer-token hooks fall back to
/// `POST /api/tools/memory_save` instead of falling through to the UI CSRF gate.
async fn retired_session_capture() -> Response {
    retired_route(
        "The hub makes no model calls for session capture. Save a note via POST /api/tools/memory_save.",
    )
}

pub(crate) fn retired_route(message: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "ok": false, "error": "not_found", "reason_code": "route_not_ported", "message": message
        })),
    )
        .into_response()
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION"), "tools": state.registry.len() }))
}

/// Bounded wait for `/readyz`'s lightweight SQLite probe so readiness checks
/// return promptly inside container/kubelet probe timeouts.
const READYZ_STORE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

async fn readyz(State(state): State<AppState>) -> Response {
    if state.shutdown.is_cancelled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false, "ready": false, "reason": "draining" })),
        )
            .into_response();
    }
    let Ok(permit) = state.readiness_probe.try_acquire_owned() else {
        return store_unavailable();
    };
    let db = state.hub.db().clone();
    let probe = tokio::task::spawn_blocking(move || {
        // The blocking probe can outlive the HTTP request and its timeout.
        let _permit = permit;
        db.ping_with_timeout(READYZ_STORE_TIMEOUT)
    });
    match tokio::time::timeout(READYZ_STORE_TIMEOUT, probe).await {
        Ok(Ok(Ok(()))) => Json(json!({
            "ok": true,
            "ready": true,
            "version": env!("CARGO_PKG_VERSION"),
        }))
        .into_response(),
        _ => store_unavailable(),
    }
}

fn store_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "ok": false, "ready": false, "reason": "store_unavailable" })),
    )
        .into_response()
}

async fn whoami(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
) -> Json<Value> {
    let caller = caller_for(&state, &id, session_key(&headers), Transport::Http);
    let mut body = json!({
        "identity": caller.label,
        "kind": caller.kind,
        "verified": id.verified,
        "profile": caller.profile.as_str(),
    });
    if let Some(g) = &id.grant {
        let mut cred = json!({
            "credential_id": g.credential_id,
            "kind": g.binding.kind(),
            "task_id": g.task_id,
            "tools": g.tools,
        });
        match &g.binding {
            GrantBinding::NodeItem { item_id } => cred["item_id"] = json!(item_id),
            GrantBinding::DispatchRun { run_id, fence } => {
                cred["run_id"] = json!(run_id);
                cred["fence"] = json!(fence);
            }
        }
        body["session_credential"] = cred;
    }
    Json(body)
}

async fn list_tools(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
) -> Json<Value> {
    let caller = caller_for(&state, &id, session_key(&headers), Transport::Http);
    let registry = &state.registry;
    let tools: Vec<Value> = grant::scope(id.grant.clone(), async {
        registry
            .visible_to(&state.hub, &caller)
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "family": t.family,
                    "read_only": t.read_only,
                    "input_schema": t.input_schema,
                })
            })
            .collect()
    })
    .await;
    Json(json!({ "count": tools.len(), "tools": tools }))
}

/// Map an error to an HTTP status.
pub fn status_for(e: &UaError) -> StatusCode {
    match e {
        UaError::InvalidArgument(_) | UaError::InvalidArgumentCode { .. } => StatusCode::BAD_REQUEST,
        UaError::NotFound(_) => StatusCode::NOT_FOUND,
        UaError::Denied { .. } => StatusCode::FORBIDDEN,
        UaError::ApprovalRequired { .. } => StatusCode::ACCEPTED,
        UaError::Conflict(_) | UaError::ConflictCode { .. } => StatusCode::CONFLICT,
        UaError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
        UaError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        UaError::NotImplemented { .. } => StatusCode::NOT_IMPLEMENTED,
    }
}

fn error_response(e: &UaError) -> Response {
    crate::limits::refused(e).unwrap_or_else(|| (status_for(e), Json(e.to_json())).into_response())
}

async fn call_tool(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let caller = caller_for(&state, &id, session_key(&headers), Transport::Http);
    let args = body.map(|Json(v)| v).unwrap_or(Value::Null);
    match grant::scope(id.grant.clone(), state.registry.call(&state.hub, &caller, &name, args)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => error_response(&e),
    }
}

/// Most channel names one stream request lists.
const STREAM_CHANNELS_MAX: usize = 50;

#[derive(Deserialize)]
struct StreamQuery {
    channel_prefix: Option<String>,
    /// Channel names separated by commas, unioned with `channel_prefix`. A
    /// trailing `*` makes a name a prefix, as in `event_log_query`.
    channels: Option<String>,
    /// Only events of this organization (hub-wide readers may pass any
    /// organization id; any other caller may pass only its own, else 403
    /// `org_forbidden`).
    org_id: Option<String>,
    /// Resume after this seq when no `Last-Event-ID` header is sent.
    after_seq: Option<i64>,
}

/// Ledger events as server-sent events: event name = channel, id = seq,
/// data = the event as JSON. A `gap` event names a range that may be
/// missing. A final `auth_revoked` event (data `{auth_revoked, reason}`)
/// says the caller is no longer let in; clients should stop reconnecting. Scoped and resumable as described in [`crate::events`].
async fn event_stream(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Response {
    let caller = caller_for(&state, &id, session_key(&headers), Transport::Http);
    let channels: Vec<String> = q
        .channels
        .iter()
        .flat_map(|c| c.split(','))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(Into::into)
        .collect();
    if channels.len() > STREAM_CHANNELS_MAX {
        let e = UaError::invalid(format!("a stream names at most {STREAM_CHANNELS_MAX} channels"));
        return (status_for(&e), Json(e.to_json())).into_response();
    }
    let scope = EventScope {
        channels: (!channels.is_empty()).then_some(channels),
        channel_prefix: q.channel_prefix.filter(|p| !p.is_empty()),
        org_id: q.org_id.map(|o| o.trim().to_string()).filter(|o| !o.is_empty()),
    };
    let resume = events::resume_point(&headers, q.after_seq);
    let auth = events::StreamAuth::from_request(&headers, &caller, "/api/events/stream");
    match events::open(&state, &caller, auth, scope, resume).await {
        Ok(stream) => Sse::new(stream.map(sse_json)).keep_alive(KeepAlive::default()).into_response(),
        Err(e) => error_response(&e),
    }
}

fn sse_json(item: StreamItem) -> Result<SseEvent, Infallible> {
    Ok(match item {
        StreamItem::Event(ev) => {
            let (channel, seq) = (ev.channel.clone(), ev.seq);
            // The row event_log_query returns, `trust` label included.
            let data = labelled(*ev).map(|v| v.to_string()).unwrap_or_default();
            SseEvent::default().event(channel).id(seq.to_string()).data(data)
        }
        StreamItem::Gap { after_seq, until_seq, reason } => SseEvent::default()
            .event("gap")
            .data(StreamItem::gap_json(after_seq, until_seq, reason).to_string()),
        StreamItem::Revoked { reason } => {
            SseEvent::default().event("auth_revoked").data(StreamItem::revoked_json(reason).to_string())
        }
    })
}
