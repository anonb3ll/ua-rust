//! Bearer-only hook inbox routes, matching the Python hub's shapes so the
//! shared `hub-inbox` hook runs unchanged across harnesses.
//!
//! | Route | Governing tool / store |
//! |---|---|
//! | `POST /api/inbox/session` | `session_start` + `coordination_manage` (`session_wake_opt_in`) |
//! | `GET  /api/inbox/summary` | `message_list` (`unread_only = true`, read-only digest, newest first) |
//! | `POST /api/inbox/session/owed` | `coordination_manage` (`session_owed_check`; policy key `coordination_manage:session_owed_check`) |
//!
//! All three routes require a hub bearer token (static or managed agent token):
//! browser session cookies, OAuth tokens (`uao_`), `uas_` session credentials
//! and unauthenticated local requests are refused.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{Map, Value, json};
use ua_core::identity::Transport;
use ua_core::{Caller, UaError};
use ua_tools::Spend;
use ua_tools::org_limits::Work;

use crate::AppState;
use crate::auth::{AuthIdentity, caller_for, session_key};
use crate::compat_api::{object_body, pending, tool_err};
use crate::limits;

/// Maximum length (in Unicode characters) of string fields accepted by inbox
/// hook routes.
const INBOX_FIELD_MAX: usize = 512;
/// Session kind recorded for hook-registered Claude Code sessions (matching
/// Python), and for any id that names no known harness.
const INBOX_SESSION_KIND: &str = "claude_code";
/// Harnesses the shared `hub-inbox` hook registers as `<harness>:<id>`
/// (Claude Code sessions keep their bare id). Their sessions take the
/// harness name as their kind.
const INBOX_HARNESS_KINDS: [&str; 5] = ["codex", "devin", "cursor", "agy", "hermes"];
/// Hard cap on `GET /api/inbox/summary` rows, whatever `limit` asks for.
const SUMMARY_MAX_LIMIT: i64 = 20;
/// Maximum characters kept from a message body's first non-empty line.
const PREVIEW_CHARS: usize = 160;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/inbox/session", post(session_register))
        .route("/api/inbox/summary", get(summary))
        .route("/api/inbox/session/owed", post(session_owed))
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

/// Guard an inbox route: require a verified hub bearer token (static or
/// managed). Browser cookies, OAuth tokens, session credentials and anonymous
/// requests are refused.
fn require_inbox_bearer(id: &AuthIdentity) -> Result<(), Box<Response>> {
    if !id.verified || !id.hub_bearer {
        return Err(Box::new(err(StatusCode::UNAUTHORIZED, "hub bearer token required")));
    }
    Ok(())
}

fn caller(state: &AppState, id: &AuthIdentity, headers: &HeaderMap) -> Caller {
    caller_for(state, id, session_key(headers), Transport::Http)
}

fn may(state: &AppState, caller: &Caller, tool: &str) -> bool {
    state.hub.allows_tool(caller, tool)
}

/// A trimmed optional string field from a JSON object body, bounded to
/// [`INBOX_FIELD_MAX`] characters.
fn inbox_field(body: &Map<String, Value>, key: &str) -> Result<Option<String>, Box<Response>> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > INBOX_FIELD_MAX {
                return Err(Box::new(err(
                    StatusCode::BAD_REQUEST,
                    format!("{key} must be at most {INBOX_FIELD_MAX} characters"),
                )));
            }
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(Box::new(err(StatusCode::BAD_REQUEST, format!("{key} must be a string")))),
    }
}

/// Parse an integer query parameter in `[minimum, i64::MAX]`, matching Python's
/// `_inbox_int` validation and messages.
fn inbox_int(
    q: &HashMap<String, String>,
    name: &str,
    default: Option<i64>,
    minimum: i64,
) -> Result<Option<i64>, Box<Response>> {
    let Some(raw) = q.get(name).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    let parsed: i128 = raw
        .trim()
        .parse()
        .map_err(|_| Box::new(err(StatusCode::BAD_REQUEST, format!("{name} must be an integer"))))?;
    if parsed < i128::from(minimum) {
        return Err(Box::new(err(StatusCode::BAD_REQUEST, format!("{name} must be at least {minimum}"))));
    }
    if parsed > i128::from(i64::MAX) {
        return Err(Box::new(err(StatusCode::BAD_REQUEST, format!("{name} must be at most {}", i64::MAX))));
    }
    Ok(Some(parsed as i64))
}

/// First non-empty trimmed line of `body`, capped at [`PREVIEW_CHARS`].
fn preview_of(body: Option<&str>) -> String {
    let Some(body) = body else {
        return String::new();
    };
    body.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().take(PREVIEW_CHARS).collect())
        .unwrap_or_default()
}

/// The session kind for a hook registration: the prefix of
/// `external_session_id` before its first `:` when that names a known
/// harness, otherwise `claude_code`.
fn inbox_session_kind(external_session_id: &str) -> &'static str {
    external_session_id
        .split_once(':')
        .and_then(|(prefix, _)| INBOX_HARNESS_KINDS.into_iter().find(|k| *k == prefix))
        .unwrap_or(INBOX_SESSION_KIND)
}

/// `POST /api/inbox/session`: register or refresh the caller's session and
/// record (or clear) its idle-wake opt-in without ever self-granting wakes.
async fn session_register(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = require_inbox_bearer(&id) {
        return *r;
    }
    let caller = caller(&state, &id, &headers);
    if !may(&state, &caller, "session_start") {
        return err(StatusCode::FORBIDDEN, "session_start is not allowed for this profile");
    }
    let body = match object_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let external_session_id = match inbox_field(&body, "external_session_id") {
        Ok(Some(v)) => v,
        Ok(None) => return err(StatusCode::BAD_REQUEST, "external_session_id is required"),
        Err(r) => return *r,
    };
    let host = match inbox_field(&body, "host") {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let cwd = match inbox_field(&body, "cwd") {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let wake = match body.get("wake") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return err(StatusCode::BAD_REQUEST, "wake must be a boolean"),
    };
    let source = match inbox_field(&body, "source") {
        Ok(Some(s)) => {
            if !matches!(s.as_str(), "startup" | "compact" | "resume" | "clear") {
                return err(StatusCode::BAD_REQUEST, "source must be one of startup, compact, resume, clear");
            }
            Some(s)
        }
        Ok(None) => None,
        Err(r) => return *r,
    };
    let include_context_pack = match body.get("include_context_pack") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return err(StatusCode::BAD_REQUEST, "include_context_pack must be a boolean"),
    };
    let task_id = match body.get("task_id") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64() {
            Some(n) if n > 0 => Some(n),
            _ => return err(StatusCode::BAD_REQUEST, "task_id must be a positive integer"),
        },
    };
    let budget = match body.get("budget") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64() {
            Some(n) if (1..=8_000).contains(&n) => Some(n),
            _ => return err(StatusCode::BAD_REQUEST, "budget must be an integer between 1 and 8000"),
        },
    };

    let mut start_args = json!({
        "kind": inbox_session_kind(&external_session_id),
        "external_session_id": external_session_id,
    });
    if let Some(h) = host {
        start_args["host"] = json!(h);
    }
    if let Some(tid) = task_id {
        start_args["task_id"] = json!(tid);
    }
    if let Some(c) = cwd {
        start_args["meta"] = json!({ "cwd": c });
    }
    // Several calls, one write of the organization's budget: taken before the
    // first, so a refusal never leaves a session half registered.
    let spend = Spend::Work { operation: "session_start", work: Work::Write };
    let permit = match limits::request(&state, &caller, spend).await {
        Ok(permit) => permit,
        Err(e) => return tool_err(&e),
    };
    let register = Register { start_args, wake, source, include_context_pack, task_id, budget };
    limits::holding(permit, register.run(&state, &caller)).await
}

/// A checked `POST /api/inbox/session`.
struct Register {
    start_args: Value,
    wake: bool,
    source: Option<String>,
    include_context_pack: bool,
    task_id: Option<i64>,
    budget: Option<i64>,
}

impl Register {
    async fn run(self, state: &AppState, caller: &Caller) -> Response {
        let Self { start_args, wake, source, include_context_pack, task_id, budget } = self;
        let started = match state.registry.call(&state.hub, caller, "session_start", start_args.clone()).await
        {
            Ok(v) => v,
            Err(UaError::ApprovalRequired { approval_id, .. }) => {
                return pending(approval_id, "session_start", start_args);
            }
            Err(e) => return tool_err(&e),
        };
        let Some(session_id) = started.get("session_id").and_then(Value::as_str).map(str::to_string) else {
            return err(StatusCode::SERVICE_UNAVAILABLE, "could not register session");
        };

        // Every registration restates wake opt-in (omitting `wake` withdraws any
        // prior request) without granting authority. Profiles that allow
        // `session_start` but not `coordination_manage:session_wake_opt_in`
        // (such as `reviewer` / `research`) succeed when `wake` is false.
        let can_wake = state.hub.allows_action(caller, "coordination_manage", "session_wake_opt_in");
        let wake_granted = if can_wake || wake {
            let wake_args = json!({
                "action": "session_wake_opt_in",
                "params": {
                    "session_id": session_id,
                    "wake": wake,
                }
            });
            match state.registry.call(&state.hub, caller, "coordination_manage", wake_args.clone()).await {
                Ok(v) => {
                    v.get("state").and_then(|s| s.get("granted")).and_then(Value::as_bool).unwrap_or(false)
                }
                Err(UaError::ApprovalRequired { approval_id, .. }) => {
                    return pending(approval_id, "coordination_manage", wake_args);
                }
                Err(e) => return tool_err(&e),
            }
        } else {
            false
        };

        let mut out = json!({
            "session_id": session_id,
            "agent": caller.label,
            "wake": wake,
            "wake_granted": wake_granted,
        });
        let is_compact_or_resume = matches!(source.as_deref(), Some("compact" | "resume"));
        if is_compact_or_resume || include_context_pack {
            let effective_source = source.as_deref().unwrap_or("startup");
            let default_budget = if is_compact_or_resume { 4_000 } else { 2_000 };
            let effective_task_id = task_id.or_else(|| started.get("task_id").and_then(Value::as_i64));
            match ua_tools::families::sessions_lifecycle::build_hook_resume_block(
                &state.hub,
                caller,
                &session_id,
                effective_source,
                effective_task_id,
                budget.unwrap_or(default_budget),
            )
            .await
            {
                Ok(rendered) => {
                    out["context_pack_mode"] =
                        json!(if is_compact_or_resume { "compaction_resume" } else { "startup" });
                    out["context_pack_block"] = json!(rendered.text);
                    out["context_pack_marker"] = json!(rendered.marker);
                    out["injected_note_ids"] = json!(rendered.injected_ids);
                    out["pointer_note_ids"] = json!(rendered.pointer_ids);
                    out["context_pack_truncated"] = json!(rendered.truncated);
                }
                Err(e) => {
                    out["context_pack_unavailable"] = json!(e.to_string());
                }
            }
        }

        Json(out).into_response()
    }
}

/// `GET /api/inbox/summary`: read-only digest of the caller's unread mail,
/// newest first, heartbeating `session_id` when given. Never marks mail read.
async fn summary(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = require_inbox_bearer(&id) {
        return *r;
    }
    let caller = caller(&state, &id, &headers);
    if !may(&state, &caller, "message_list") {
        return err(StatusCode::FORBIDDEN, "message_list is not allowed for this profile");
    }
    let limit = match inbox_int(&q, "limit", Some(5), 1) {
        Ok(Some(n)) => n.min(SUMMARY_MAX_LIMIT),
        Ok(None) => 5,
        Err(r) => return *r,
    };
    let after_seq = match inbox_int(&q, "after_seq", None, 0) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let session_id = q.get("session_id").map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string);
    if session_id.as_deref().is_some_and(|s| s.chars().count() > INBOX_FIELD_MAX) {
        return err(StatusCode::BAD_REQUEST, "session_id is too long");
    }

    // Call `message_list` without `after_seq` so it fetches the newest `limit`
    // unread rows (`ORDER BY event_seq DESC LIMIT ?`, then reversed), plus the
    // total `unread` count and `next_seq` (= MAX(event_seq) across all unread
    // mail). Filtering those newest `limit` rows by `seq > after_seq` in
    // descending order is identical to querying `event_seq > after_seq ORDER BY
    // event_seq DESC LIMIT ?`, because `seq > after_seq` is a strict prefix of
    // the descending order.
    let mut args = json!({
        "unread_only": true,
        "limit": limit,
    });
    if let Some(sid) = &session_id {
        args["session_id"] = json!(sid);
    }
    let listed = match state.registry.call(&state.hub, &caller, "message_list", args.clone()).await {
        Ok(v) => v,
        Err(UaError::InvalidArgument(msg)) if session_id.is_some() && msg.contains("is not a session of") => {
            return err(StatusCode::FORBIDDEN, msg);
        }
        Err(UaError::ApprovalRequired { approval_id, .. }) => {
            return pending(approval_id, "message_list", args);
        }
        Err(e) => return tool_err(&e),
    };

    let unread = listed.get("unread").and_then(Value::as_i64).unwrap_or(0);
    let newest_seq = listed.get("next_seq").and_then(Value::as_i64).unwrap_or(0);
    let messages: Vec<Value> = listed
        .get("messages")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .rev()
                .filter(|r| after_seq.is_none_or(|a| r.get("seq").and_then(Value::as_i64).unwrap_or(0) > a))
                .map(|r| {
                    json!({
                        "message_id": r.get("message_id").cloned().unwrap_or(Value::Null),
                        "seq": r.get("seq").cloned().unwrap_or(json!(0)),
                        "from_agent": r.get("from_agent").cloned().unwrap_or(Value::Null),
                        "sender_kind": r.get("sender_kind").cloned().unwrap_or(Value::Null),
                        "act": r.get("act").cloned().unwrap_or(Value::Null),
                        "conversation_id": r.get("conversation_id").cloned().unwrap_or(Value::Null),
                        "task_id": r.get("task_id").cloned().unwrap_or(Value::Null),
                        "expects_reply": r.get("expects_reply").and_then(Value::as_bool).unwrap_or(false),
                        "created_at": r.get("created_at").cloned().unwrap_or(Value::Null),
                        "preview": preview_of(r.get("body").and_then(Value::as_str)),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Json(json!({
        "agent": caller.label,
        "session_id": session_id,
        "unread": unread,
        "newest_seq": newest_seq,
        "messages": messages,
    }))
    .into_response()
}

/// `POST /api/inbox/session/owed`: report-only turn-end debt check for the
/// Stop hook, run through the registry as `coordination_manage`
/// `session_owed_check` so profile, action and policy admission (policy key
/// `coordination_manage:session_owed_check`) and call recording apply before
/// anything is read or written. Another agent's (or another organization's)
/// session answers 404.
async fn session_owed(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = require_inbox_bearer(&id) {
        return *r;
    }
    let caller = caller(&state, &id, &headers);
    let body = match object_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let session_id = match inbox_field(&body, "session_id") {
        Ok(Some(v)) => v,
        Ok(None) => return err(StatusCode::BAD_REQUEST, "session_id is required"),
        Err(r) => return *r,
    };

    let args = json!({ "action": "session_owed_check", "params": { "session_id": session_id } });
    match state.registry.call(&state.hub, &caller, "coordination_manage", args.clone()).await {
        Ok(report) => Json(report).into_response(),
        Err(UaError::ApprovalRequired { approval_id, .. }) => {
            pending(approval_id, "coordination_manage", args)
        }
        Err(e) => tool_err(&e),
    }
}
