//! Server-rendered Control Center at `/ui`.
//!
//! Pages are askama templates (`templates/ui/`), interactivity is htmx, and
//! the static files are embedded with memory-serve. Every read and write goes
//! through [`ua_tools::Registry::call`] with the request's caller (transport
//! `ui`), so profiles, policy, the approval gate and the ledger apply exactly
//! as they do for MCP.
//!
//! State-changing requests need the CSRF token ([`csrf`]). Actions answer
//! with `303 See Other` back to the page plus a fixed flash code; a refused
//! action re-renders the page with the error and the refusal's status.

pub mod csrf;

mod coord;
mod kg;
mod spa;

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use askama_web::WebTemplate;
use axum::Router;
use axum::extract::{FromRequestParts, Path, Query};
use axum::http::header::{HeaderMap, HeaderName};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, UaError, UaResult};
use ua_tools::Spend;
use ua_tools::org_limits::{Permit, Work};

use crate::AppState;
use crate::auth::{AuthIdentity, caller_for, session_key};
use crate::limits;

/// Every `/ui` route, with the CSRF middleware and the embedded assets.
pub fn routes(state: AppState) -> Router<AppState> {
    let assets = memory_serve::load!().index_file(None).into_router();
    Router::new()
        .route("/ui", get(redirect_root))
        .route("/ui/", get(redirect_root))
        .route("/ui/app", get(spa::page))
        .route("/ui/app/", get(spa::page))
        .route("/ui/app/{*path}", get(spa::page))
        .route("/ui/inbox", get(redirect_inbox))
        .route("/ui/approvals/{id}", get(redirect_approval_detail))
        .route("/ui/work", get(redirect_work))
        .route("/ui/tasks/{id}", get(redirect_task_detail))
        .route("/ui/plans", get(redirect_plans))
        .route("/ui/plans/{id}", get(redirect_plan_detail))
        .route("/ui/delegations/{id}", get(redirect_delegation_detail))
        .route("/ui/agents", get(coord::agents))
        .route("/ui/messages", get(coord::messages))
        .route("/ui/runs", get(redirect_runs))
        .route("/ui/runs/{id}", get(redirect_run_detail))
        .route("/ui/routines", get(redirect_routines))
        .route("/ui/costs", get(redirect_costs))
        .route("/ui/memory", get(redirect_memory))
        .route("/ui/memory/{id}", get(redirect_memory_note))
        .route("/ui/kg", get(kg::index))
        .route("/ui/kg/entities/{id}", get(kg::entity))
        .route("/ui/kg/review", get(kg::review))
        .route("/ui/kg/review/facts/{id}", post(kg::review_fact))
        .route("/ui/kg/review/merges", post(kg::review_merge))
        .route("/ui/kg/review/ontology/publish", post(kg::publish_ontology))
        .route("/ui/kg/graph", get(kg::graph))
        .route("/ui/computations", get(redirect_computations))
        .route("/ui/computations/{id}", get(redirect_computation_detail))
        .route("/ui/activity", get(redirect_activity))
        .nest("/ui/static", assets)
        .layer(axum::middleware::from_fn_with_state(state, csrf::protect))
}

/// Redirect a retired classic `/ui` route to its React `/ui/app` view.
///
/// Classic templates enable `hx-boost="true"` on `<body>`, so clicking an
/// internal link to a retired route sends `HX-Request: true` over XHR. A
/// plain `302`/`303` redirect would cause htmx to follow the redirect inside
/// XHR and swap only `<body>` of the React `index.html`, skipping its `<head>`
/// module script and leaving a blank page. Answering `200 OK` with an empty
/// body and `HX-Redirect` makes htmx perform a full page load instead.
fn redirect_to_app_with_status(
    headers: &HeaderMap,
    status: StatusCode,
    location: impl Into<String>,
) -> Response {
    let loc = location.into();
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if is_htmx {
        (
            StatusCode::OK,
            [(HeaderName::from_static("hx-redirect"), loc), (header::VARY, "HX-Request".to_string())],
            "",
        )
            .into_response()
    } else {
        (status, [(header::LOCATION, loc), (header::VARY, "HX-Request".to_string())]).into_response()
    }
}

fn redirect_to_app(headers: &HeaderMap, location: impl Into<String>) -> Response {
    redirect_to_app_with_status(headers, StatusCode::FOUND, location)
}

async fn redirect_root(headers: HeaderMap) -> Response {
    redirect_to_app_with_status(&headers, StatusCode::SEE_OTHER, "/ui/app/approvals")
}

async fn redirect_inbox(headers: HeaderMap) -> Response {
    redirect_to_app(&headers, "/ui/app/approvals")
}

async fn redirect_approval_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/approvals/{id}?{q}"),
        _ => format!("/ui/app/approvals/{id}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_work(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/work?{q}"),
        _ => "/ui/app/work".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_task_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let extra: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|part| !part.is_empty() && !part.starts_with("task=") && *part != "task")
        .collect();
    let loc = if extra.is_empty() {
        format!("/ui/app/work?task={id}")
    } else {
        format!("/ui/app/work?task={id}&{}", extra.join("&"))
    };
    redirect_to_app(&headers, loc)
}

fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn redirect_plans(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/plans?{q}"),
        _ => "/ui/app/plans".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_plan_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/plans/{seg}?{q}"),
        _ => format!("/ui/app/plans/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_delegation_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/delegations/{id}?{q}"),
        _ => format!("/ui/app/delegations/{id}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_memory(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/memory?{q}"),
        _ => "/ui/app/memory".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_memory_note(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/memory/{seg}?{q}"),
        _ => format!("/ui/app/memory/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_runs(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/runs?{q}"),
        _ => "/ui/app/runs".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_run_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/runs/{seg}?{q}"),
        _ => format!("/ui/app/runs/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_routines(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/routines?{q}"),
        _ => "/ui/app/routines".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_costs(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/costs?{q}"),
        _ => "/ui/app/costs".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_computations(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/computations?{q}"),
        _ => "/ui/app/computations".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_computation_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/computations/{seg}?{q}"),
        _ => format!("/ui/app/computations/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_activity(headers: HeaderMap, uri: Uri) -> Response {
    let kept: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|part| !part.is_empty() && !part.starts_with("verify=") && *part != "verify")
        .collect();
    let loc = if kept.is_empty() {
        "/ui/app/activity".to_string()
    } else {
        format!("/ui/app/activity?{}", kept.join("&"))
    };
    redirect_to_app(&headers, loc)
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/missing.html")]
pub struct MissingPage {
    pub page: PageCtx,
    pub what: String,
    pub back: &'static str,
}

/// What the shared layout needs on every page.
#[derive(Debug, Clone)]
pub struct PageCtx {
    pub nav: &'static str,
    pub title: String,
    pub who: String,
    pub verified: bool,
    pub kind: String,
    pub profile: String,
    pub csrf: String,
    /// The browser session's own CSRF token, for the sign-out form; `None`
    /// without a cookie session (a bearer token has nothing to sign out).
    pub session_csrf: Option<String>,
    pub flash: Option<String>,
    pub error: Option<String>,
}

/// The per-request UI context: the governed caller plus layout data.
pub struct Ui {
    pub state: AppState,
    pub caller: Caller,
    pub verified: bool,
    pub csrf: String,
    pub session_csrf: Option<String>,
    pub flash: Option<String>,
    /// The organization's budget for this one page or action: every call it
    /// makes rides on it.
    permit: Option<Arc<Permit>>,
}

impl FromRequestParts<AppState> for Ui {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        // Fail closed: the auth layer always sets the identity. If a router
        // change ever drops that layer, refuse rather than run as anonymous.
        let Some(id) = parts.extensions.get::<AuthIdentity>().cloned() else {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "identity layer missing").into_response());
        };
        let csrf = parts
            .extensions
            .get::<csrf::CsrfToken>()
            .map(|t| t.0.clone())
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "csrf layer missing").into_response())?;
        let caller = caller_for(state, &id, session_key(&parts.headers), Transport::Ui);
        let q: HashMap<String, String> =
            Query::try_from_uri(&parts.uri).map(|Query(q)| q).unwrap_or_default();
        let approval = q.get("approval").and_then(|a| a.parse::<i64>().ok());
        let flash = q.get("flash").and_then(|f| flash_text(f, approval));
        let session_csrf = crate::login::csrf_token(&parts.extensions).map(str::to_string);
        let work = page_work(parts);
        let mut ui = Self {
            state: state.clone(),
            caller,
            verified: id.verified,
            csrf,
            session_csrf,
            flash,
            permit: None,
        };
        let spend = Spend::Work { operation: parts.uri.path(), work };
        match limits::request(state, &ui.caller, spend).await {
            Ok(permit) => ui.permit = permit,
            Err(e) => return Err(ui.refused(&e)),
        }
        Ok(ui)
    }
}

/// What the strongest call of a page needs. Every action (a POST) writes, and
/// so does the agents page, whose session list first closes the sessions that
/// went stale. Every other page only reads.
fn page_work(parts: &Parts) -> Work {
    let writes = parts.method == Method::POST || parts.uri.path() == "/ui/agents";
    if writes { Work::Write } else { Work::Read }
}

impl Ui {
    /// The answer when the organization's budget refuses the page: a page
    /// that says so.
    fn refused(&self, e: &UaError) -> Response {
        let Some(flat) = limits::refused(e) else { return limits::status(e).into_response() };
        let page = MissingPage {
            page: self.page("", "Try again later", Some(e.to_string())),
            what: "page".into(),
            back: "/ui",
        };
        let mut resp = render(flat.status(), page);
        if let Some(wait) = flat.headers().get(header::RETRY_AFTER) {
            resp.headers_mut().insert(header::RETRY_AFTER, wait.clone());
        }
        resp
    }

    /// Run part of this page's work on the page's own budget.
    fn held<F: Future>(&self, fut: F) -> impl Future<Output = F::Output> {
        limits::holding(self.permit.clone(), fut)
    }

    /// Call a tool as this request's caller.
    pub async fn call(&self, tool: &str, args: Value) -> UaResult<Value> {
        let provenance = ua_core::CallerProvenance::new(
            ua_core::ProvenanceSource::Ui,
            "control-center",
            Some(env!("CARGO_PKG_VERSION")),
            None,
        );
        ua_tools::approvals::with_caller_provenance(
            provenance,
            self.held(self.state.registry.call(&self.state.hub, &self.caller, tool, args)),
        )
        .await
    }

    /// Whether this request is a verified human's browser session, the only
    /// caller whose page reads may leave no `tool_calls` rows.
    fn human_session(&self) -> bool {
        self.session_csrf.is_some() && self.verified && self.caller.kind == ActorKind::Human
    }

    /// A read that composes a page. For a verified human's browser session it
    /// runs inside [`ua_tools::registry::page_reads`], so a successful
    /// skip-eligible read leaves no `tool_calls` row. Any other caller (an
    /// agent token on `/ui`, local anonymous use) records every call as
    /// [`Ui::call`] does.
    pub async fn call_read(&self, tool: &str, args: Value) -> UaResult<Value> {
        if self.human_session() {
            ua_tools::registry::page_reads(self.call(tool, args)).await
        } else {
            self.call(tool, args).await
        }
    }

    /// Like [`Ui::call_read`], with the error flattened to display text.
    pub async fn read(&self, tool: &str, args: Value) -> Result<Value, String> {
        self.call_read(tool, args).await.map_err(|e| describe(tool, &e))
    }

    pub fn page(&self, nav: &'static str, title: impl Into<String>, error: Option<String>) -> PageCtx {
        PageCtx {
            nav,
            title: title.into(),
            who: self.caller.label.clone(),
            verified: self.verified,
            kind: serde_json::to_value(self.caller.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            profile: self.caller.profile.as_str().to_string(),
            csrf: self.csrf.clone(),
            session_csrf: self.session_csrf.clone(),
            flash: self.flash.clone(),
            error,
        }
    }
}

/// Fixed flash messages. Only these codes render, so a crafted link cannot
/// put arbitrary text on the page.
fn flash_text(code: &str, approval: Option<i64>) -> Option<String> {
    let text = match code {
        "kg_fact_accepted" => "Proposed fact accepted.",
        "kg_fact_rejected" => "Proposed fact rejected.",
        "kg_entity_merged" => "Entities merged.",
        "kg_ontology_published" => "Draft ontology definition published.",
        "parked" => {
            return Some(match approval {
                Some(id) => {
                    format!("This change needs a human approval: approval #{id} is pending in the Inbox.")
                }
                None => "This change needs a human approval; it is pending in the Inbox.".into(),
            });
        }
        _ => return None,
    };
    Some(text.to_string())
}

/// One line describing a refused call.
pub fn describe(tool: &str, e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, reason, .. } if reason_code == "profile_denied" => {
            format!("{tool} is not available to your profile ({reason})")
        }
        other => crate::compat_api::public_error_message(other),
    }
}

/// The result of a write through the registry.
pub enum Outcome {
    Done(Value),
    Parked(i64),
    Failed(StatusCode, String),
}

pub fn outcome(tool: &str, r: UaResult<Value>) -> Outcome {
    match r {
        Ok(v) => Outcome::Done(v),
        Err(UaError::ApprovalRequired { approval_id, .. }) => Outcome::Parked(approval_id),
        Err(e) => Outcome::Failed(limits::status(&e), describe(tool, &e)),
    }
}

/// `303 See Other` to `path` with a flash code.
pub fn redirect(path: &str, flash: &str, approval: Option<i64>) -> Response {
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut loc = format!("{path}{sep}flash={flash}");
    if let Some(a) = approval {
        loc.push_str(&format!("&approval={a}"));
    }
    (StatusCode::SEE_OTHER, [(header::LOCATION, loc)]).into_response()
}

/// Render a template with a status code.
pub fn render(status: StatusCode, tpl: impl IntoResponse) -> Response {
    (status, tpl).into_response()
}

// ---------------------------------------------------------------------------
// JSON helpers for view models.

/// A field as display text: strings as-is, numbers and booleans printed,
/// null and missing as empty.
pub fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

pub fn int(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or_default()
}

pub fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
}

/// Shorten long text for a list cell.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

const SECRET_HINTS: [&str; 8] =
    ["token", "secret", "password", "passwd", "api_key", "apikey", "authorization", "cookie"];

/// Replace values under secret-shaped keys with a marker, at any depth.
pub fn redact(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, val) in m {
                let lk = k.to_ascii_lowercase();
                if SECRET_HINTS.iter().any(|h| lk.contains(h)) {
                    out.insert(k.clone(), json!("[redacted]"));
                } else {
                    out.insert(k.clone(), redact(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        other => other.clone(),
    }
}

/// Pretty, redacted JSON for display.
pub fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(&redact(v)).unwrap_or_default()
}

/// Treat an empty form field as absent.
pub fn non_empty(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_secret_keys_at_depth() {
        let v = json!({"a": 1, "nested": {"api_key": "x", "list": [{"Token": "y"}]}});
        let r = redact(&v);
        assert_eq!(r["nested"]["api_key"], "[redacted]");
        assert_eq!(r["nested"]["list"][0]["Token"], "[redacted]");
        assert_eq!(r["a"], 1);
    }

    #[test]
    fn unknown_flash_codes_render_nothing() {
        assert!(flash_text("<script>", None).is_none());
        assert!(flash_text("parked", Some(4)).unwrap().contains("#4"));
    }

    #[test]
    fn segments_keep_unreserved_characters_and_encode_the_rest() {
        assert_eq!(encode_path_segment("run-1-ab_c.d~"), "run-1-ab_c.d~");
        assert_eq!(encode_path_segment("a/b?c d"), "a%2Fb%3Fc%20d");
        assert_eq!(encode_path_segment("é"), "%C3%A9");
    }
}
