//! Web UI and compatibility API, driven through the full router with an
//! in-memory hub.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

use crate::common;

const OPERATOR_TOKEN: &str = "operator-test-token-0001";
const BUILDER_TOKEN: &str = "builder-test-token-0002";

/// The suite covers both token and local (unauthenticated) callers, so auth
/// enforcement is switched off explicitly.
fn local_config() -> Config {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = false;
    cfg
}

fn config() -> Config {
    let mut cfg = local_config();
    cfg.agent_tokens =
        Some(SecretString::from(format!("operator:{OPERATOR_TOKEN},builder-1:{BUILDER_TOKEN}")));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg
}

fn app(cfg: Config) -> (Router, AppState) {
    let hub = Hub::in_memory(cfg).unwrap();
    // `ua serve` runs the hub-owner bootstrap before serving (slice M2).
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    (ua_server::router(state.clone(), CancellationToken::new()), state)
}

/// A small POST probe under `/ui` wrapped in the exact production middleware
/// stack (`guard::protect` -> `auth::authenticate` -> `ui::csrf::protect`), so
/// valid-token pass-through stays covered after all classic `/ui` POST forms
/// are retired.
fn csrf_probe_router(state: AppState) -> Router {
    Router::new()
        .route("/ui/_csrf_probe", axum::routing::post(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn_with_state(state.clone(), ua_server::ui::csrf::protect))
        .layer(axum::middleware::from_fn_with_state(state.clone(), ua_server::auth::authenticate))
        .layer(axum::middleware::from_fn_with_state(state.clone(), ua_server::guard::protect))
        .with_state(state)
}

fn builder() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn local() -> Caller {
    Caller::local("local", Transport::Cli)
}

async fn call(state: &AppState, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
    state.registry.call(&state.hub, who, tool, args).await
}

async fn send(app: &Router, req: Request<Body>) -> Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

async fn body_text(resp: Response<Body>) -> String {
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn body_json(resp: Response<Body>) -> Value {
    serde_json::from_str(&body_text(resp).await).unwrap()
}

fn get(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post_json(uri: &str, token: Option<&str>, body: Value) -> Request<Body> {
    let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

/// GET a UI page and return the CSRF cookie it sets.
async fn csrf_cookie(app: &Router, token: Option<&str>) -> String {
    let resp = send(app, get("/ui/app", token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp.headers().get(header::SET_COOKIE).expect("csrf cookie").to_str().unwrap().to_string();
    assert!(cookie.contains("SameSite=Strict") && cookie.contains("HttpOnly"), "{cookie}");
    cookie.split(';').next().unwrap().split_once('=').unwrap().1.to_string()
}

fn form(
    uri: &str,
    token: Option<&str>,
    csrf_cookie: Option<&str>,
    header_token: Option<&str>,
    body: &str,
) -> Request<Body> {
    let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(c) = csrf_cookie {
        b = b.header(header::COOKIE, format!("ua_csrf={c}"));
    }
    if let Some(h) = header_token {
        b = b.header("x-csrf-token", h);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

fn approval_status(state: &AppState, id: i64) -> String {
    state.hub.db().read(|c| ua_tools::approvals::get(c, ua_core::DEFAULT_ORG, id)).unwrap().status
}

/// builder-1 calls a gated tool and gets a pending approval id.
async fn park(state: &AppState, title: &str) -> i64 {
    match call(state, &builder(), "task_add", json!({ "title": title })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected a pending approval, got {other:?}"),
    }
}

fn gated_config() -> Config {
    let mut cfg = config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg
}

#[tokio::test]
async fn every_page_renders_with_its_key_elements() {
    let (app, state) = app(local_config());
    let me = local();
    let t1 = call(
        &state,
        &me,
        "task_add",
        json!({ "title": "Wire the board", "project": "demo", "priority": "high" }),
    )
    .await
    .unwrap()["id"]
        .as_i64()
        .unwrap();
    let t2 =
        call(&state, &me, "task_add", json!({ "title": "Follow-up" })).await.unwrap()["id"].as_i64().unwrap();
    call(&state, &me, "dependency_add", json!({ "task_id": t2, "depends_on_task_id": t1 })).await.unwrap();
    call(
        &state,
        &me,
        "task_comment",
        json!({ "action": "append", "params": { "task_id": t1, "body": "first comment" } }),
    )
    .await
    .unwrap();
    let plan = call(
        &state,
        &me,
        "plan_create",
        json!({ "goal": "Ship the control center", "steps": ["render", "test"] }),
    )
    .await
    .unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let note = call(
        &state,
        &me,
        "memory_save",
        json!({ "title": "Build cache note", "content": "keep the shared cache", "tags": ["demo"] }),
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    call(&state, &me, "session_start", json!({ "kind": "interactive", "agent": "builder-1" })).await.unwrap();
    call(&state, &me, "message_send", json!({ "to_agent": "local", "from_agent": "builder-1", "act": "inform", "body": "hello from builder" }))
        .await
        .unwrap();

    // React Control Center shell renders with CSP security headers.
    let resp = send(&app, get("/ui/app", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self'"), "/ui/app: {csp}");
    assert!(body_text(resp).await.contains("id=\"root\""));

    // Legacy classic Work and Task detail routes redirect 302 to React /ui/app/work.
    let resp = send(&app, get("/ui/work?project=demo&priority=high", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/work?project=demo&priority=high");
    let resp = send(&app, get(&format!("/ui/tasks/{t1}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/work?task={t1}"));
    let resp = send(&app, get("/ui/tasks/999", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/work?task=999");
    // Legacy classic Plans and Delegations routes redirect 302 to React /ui/app.
    let resp = send(&app, get("/ui/plans?status=active", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/plans?status=active");
    let resp = send(&app, get(&format!("/ui/plans/{plan}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/plans/{plan}"));
    // Legacy classic Memory routes redirect 302 to React /ui/app/memory.
    let resp = send(&app, get("/ui/memory?q=cache", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/memory?q=cache");
    let resp = send(&app, get(&format!("/ui/memory/{note}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/memory/{note}"));
    // Legacy classic Activity route redirects 302 (stripping verify) and /ui/activity/stream is retired (404).
    let resp = send(&app, get("/ui/activity?channel_prefix=agent.memory.&verify=1", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/activity?channel_prefix=agent.memory.");
    let resp = send(&app, get("/ui/activity/stream", None)).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    // Legacy classic Agents, Messages, Runs, Routines, Costs, Knowledge Graph, and Computations routes redirect 302 to React /ui/app.
    for (from, to) in [
        ("/ui/agents", "/ui/app/agents"),
        ("/ui/agents?from=nav", "/ui/app/agents?from=nav"),
        ("/ui/messages", "/ui/app/messages"),
        ("/ui/messages?agent=builder-1&unread=1", "/ui/app/messages?agent=builder-1&unread=1"),
        ("/ui/runs?agent=builder-1", "/ui/app/runs?agent=builder-1"),
        ("/ui/runs/run-1", "/ui/app/runs/run-1"),
        ("/ui/routines", "/ui/app/routines"),
        ("/ui/costs?group_by=session", "/ui/app/costs?group_by=session"),
        ("/ui/kg?q=Billing", "/ui/app/kg?q=Billing"),
        ("/ui/kg/entities/ent-1", "/ui/app/kg/entities/ent-1"),
        ("/ui/kg/review", "/ui/app/kg/review"),
        ("/ui/kg/graph?mode=khop&seed=ent-1", "/ui/app/kg/graph?mode=khop&seed=ent-1"),
        ("/ui/computations?metric=tasks_by_status", "/ui/app/computations?metric=tasks_by_status"),
        ("/ui/computations/comp-1", "/ui/app/computations/comp-1"),
    ] {
        let resp = send(&app, get(from, None)).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "{from}");
        assert_eq!(resp.headers()[header::LOCATION], to, "{from}");
    }
    let resp = send(&app, get("/ui", None)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    // Retired classic static assets are gone (404).
    for gone in ["/ui/static/htmx-2.0.11.min.js", "/ui/static/ui.css", "/ui/static/handoff.js"] {
        let resp = send(&app, get(gone, None)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{gone}");
    }
}

/// The React page answers at every path its router owns, and each file it
/// names is one the hub serves with security headers, while retired classic
/// static files answer 404.
#[tokio::test]
async fn the_react_page_and_its_assets_are_served() {
    let (app, _) = app(local_config());
    let mut html = String::new();
    for uri in ["/ui/app", "/ui/app/", "/ui/app/work", "/ui/app/work?task=1"] {
        let resp = send(&app, get(uri, None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-cache", "{uri}");
        assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY), "{uri}");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{uri}");
        assert_eq!(resp.headers()[header::X_FRAME_OPTIONS], "DENY", "{uri}");
        assert_eq!(resp.headers()[header::REFERRER_POLICY], "same-origin", "{uri}");
        html = body_text(resp).await;
        assert!(html.contains("id=\"root\""), "{uri}");
    }
    let assets: Vec<&str> = html.split('"').filter(|s| s.starts_with("/ui/static/app/")).collect();
    assert!(
        assets.iter().any(|a| a.ends_with(".js")) && assets.iter().any(|a| a.ends_with(".css")),
        "{html}"
    );
    for uri in assets {
        let resp = send(&app, get(uri, None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY), "{uri}");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{uri}");
        assert_eq!(resp.headers()[header::X_FRAME_OPTIONS], "DENY", "{uri}");
        assert_eq!(resp.headers()[header::REFERRER_POLICY], "same-origin", "{uri}");
    }
    for gone in ["/ui/static/htmx-2.0.11.min.js", "/ui/static/ui.css", "/ui/static/handoff.js"] {
        assert_eq!(send(&app, get(gone, None)).await.status(), StatusCode::NOT_FOUND, "{gone}");
    }
}

#[tokio::test]
async fn the_react_page_needs_a_sign_in_when_auth_is_enforced() {
    let mut cfg = config();
    cfg.enforce_auth = true;
    let (app, _) = app(cfg);
    let resp = send(&app, get("/ui/app/work", None)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/login?next=%2Fui%2Fapp%2Fwork");
}

#[tokio::test]
async fn inbox_and_approval_detail_redirect_302_to_react_app() {
    let (router, _) = app(gated_config());

    let resp = send(&router, get("/ui/inbox", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/approvals");

    let resp = send(&router, get("/ui/approvals/42", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/approvals/42");

    // Notification deep links with query parameters preserve the query string across the redirect.
    let resp = send(&router, get("/ui/approvals/42?sha256=9f86d081884c", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/approvals/42?sha256=9f86d081884c");

    // Following the redirects serves the React Control Center SPA.
    for uri in ["/ui/app/approvals", "/ui/app/approvals/42"] {
        let spa = send(&router, get(uri, Some(OPERATOR_TOKEN))).await;
        assert_eq!(spa.status(), StatusCode::OK, "{uri}");
        let html = body_text(spa).await;
        assert!(html.contains(r#"id="root""#), "{uri}: {html}");
    }

    // Signed-out notification deep links still redirect to /login?next=...
    let mut auth_cfg = gated_config();
    auth_cfg.enforce_auth = true;
    let (auth_router, _) = app(auth_cfg);
    let resp = send(&auth_router, get("/ui/approvals/42?sha256=9f86d081884c", None)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?next=%2Fui%2Fapprovals%2F42%3Fsha256%3D9f86d081884c"
    );
}

#[tokio::test]
async fn state_changes_without_a_valid_csrf_token_are_refused() {
    let (app, state) = app(local_config());
    let probe = csrf_probe_router(state.clone());
    call(
        &state,
        &builder(),
        "kg_ontology_propose",
        json!({ "class": { "name": "CsrfTarget", "parent": "Service", "description": "test class" } }),
    )
    .await
    .unwrap();
    let uri = "/ui/_csrf_probe";
    let body = "kind=class&name=CsrfTarget";
    let csrf = csrf_cookie(&app, None).await;
    let other = "b".repeat(64);

    // No cookie, no token.
    let resp = send(&probe, form(uri, None, None, None, body)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Cookie but no token.
    let resp = send(&probe, form(uri, None, Some(&csrf), None, body)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Token that does not match the cookie, in the header and in the form.
    let resp = send(&probe, form(uri, None, Some(&csrf), Some(&other), body)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = send(&probe, form(uri, None, Some(&csrf), None, &format!("{body}&_csrf={other}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A valid token from another site.
    let mut req = form(uri, None, Some(&csrf), Some(&csrf), body);
    req.headers_mut().insert(header::HOST, "hub.example.com".parse().unwrap());
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    assert_eq!(send(&probe, req).await.status(), StatusCode::FORBIDDEN);
    // ... that forges `X-Forwarded-Host` to match its own origin. No proxy is
    // trusted (and no peer is known here), so the header counts for nothing.
    let mut req = form(uri, None, Some(&csrf), Some(&csrf), body);
    req.headers_mut().insert(header::HOST, "hub.example.com".parse().unwrap());
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    req.headers_mut().insert("x-forwarded-host", "evil.example.net".parse().unwrap());
    assert_eq!(send(&probe, req).await.status(), StatusCode::FORBIDDEN);

    // Valid double-submit tokens pass through (header and no-JS form field).
    let resp = send(&probe, form(uri, None, Some(&csrf), Some(&csrf), body)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(&probe, form(uri, None, Some(&csrf), None, &format!("{body}&_csrf={csrf}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Retired classic KG write routes still reject missing CSRF (403) and are gone (404) with valid CSRF.
    let retired = "/ui/kg/review/ontology/publish";
    assert_eq!(send(&app, form(retired, None, None, None, body)).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, form(retired, None, Some(&csrf), Some(&csrf), body)).await.status(),
        StatusCode::NOT_FOUND
    );

    let ont = call(&state, &local(), "kg_ontology_get", json!({})).await.unwrap();
    let published = ont["classes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "CsrfTarget" && c["status"] == "published");
    assert!(!published, "refused/retired write must not publish ontology class: {ont}");
}

#[tokio::test]
async fn work_and_task_detail_redirect_302_to_react_app_preserving_query_and_drop_classic_forms() {
    let (app, _state) = app(local_config());
    let csrf = csrf_cookie(&app, None).await;
    let post = |uri: &str, body: &str| form(uri, None, Some(&csrf), Some(&csrf), body);

    for (from, to) in [
        ("/ui/work", "/ui/app/work"),
        ("/ui/work?project=demo&priority=high&q=board", "/ui/app/work?project=demo&priority=high&q=board"),
        ("/ui/work?example=welcome", "/ui/app/work?example=welcome"),
        ("/ui/tasks/42", "/ui/app/work?task=42"),
        ("/ui/tasks/42?view=board&project=demo", "/ui/app/work?task=42&view=board&project=demo"),
        ("/ui/tasks/42?task=99&view=board", "/ui/app/work?task=42&view=board"),
        ("/ui/plans", "/ui/app/plans"),
        ("/ui/plans?status=blocked&delegations=failed", "/ui/app/plans?status=blocked&delegations=failed"),
        ("/ui/plans/plan-alpha", "/ui/app/plans/plan-alpha"),
        ("/ui/plans/plan%20alpha?tab=steps", "/ui/app/plans/plan%20alpha?tab=steps"),
        ("/ui/delegations/17", "/ui/app/delegations/17"),
        ("/ui/delegations/17?from=run", "/ui/app/delegations/17?from=run"),
        ("/ui/agents", "/ui/app/agents"),
        ("/ui/agents?from=nav", "/ui/app/agents?from=nav"),
        ("/ui/messages", "/ui/app/messages"),
        ("/ui/messages?agent=builder-1&unread=1", "/ui/app/messages?agent=builder-1&unread=1"),
        ("/ui/memory", "/ui/app/memory"),
        ("/ui/memory?q=cache&tag=ops", "/ui/app/memory?q=cache&tag=ops"),
        ("/ui/memory/note-1", "/ui/app/memory/note-1"),
        ("/ui/memory/note%201?from=kg", "/ui/app/memory/note%201?from=kg"),
        ("/ui/kg", "/ui/app/kg"),
        ("/ui/kg?q=Billing&mode=global&explain=1", "/ui/app/kg?q=Billing&mode=global&explain=1"),
        ("/ui/kg/entities/ent-1", "/ui/app/kg/entities/ent-1"),
        (
            "/ui/kg/entities/Service%201?predicate=depends_on_service&include_proposed=1",
            "/ui/app/kg/entities/Service%201?predicate=depends_on_service&include_proposed=1",
        ),
        ("/ui/kg/review", "/ui/app/kg/review"),
        ("/ui/kg/review?from=nav", "/ui/app/kg/review?from=nav"),
        ("/ui/kg/graph", "/ui/app/kg/graph"),
        (
            "/ui/kg/graph?mode=path&from=ent-1&to=ent-2&max_hops=4",
            "/ui/app/kg/graph?mode=path&from=ent-1&to=ent-2&max_hops=4",
        ),
        ("/ui/activity", "/ui/app/activity"),
        ("/ui/activity?verify=1", "/ui/app/activity"),
        ("/ui/activity?channel_prefix=agent.task.&verify=1", "/ui/app/activity?channel_prefix=agent.task."),
        ("/ui/runs", "/ui/app/runs"),
        (
            "/ui/runs?agent=builder-1&kind=session&status=failed",
            "/ui/app/runs?agent=builder-1&kind=session&status=failed",
        ),
        ("/ui/runs/run-1", "/ui/app/runs/run-1"),
        ("/ui/runs/run%201?tab=details", "/ui/app/runs/run%201?tab=details"),
        ("/ui/routines", "/ui/app/routines"),
        ("/ui/routines?from=nav", "/ui/app/routines?from=nav"),
        ("/ui/costs", "/ui/app/costs"),
        (
            "/ui/costs?group_by=session&since=2026-01-01T00:00:00Z",
            "/ui/app/costs?group_by=session&since=2026-01-01T00:00:00Z",
        ),
        ("/ui/computations", "/ui/app/computations"),
        ("/ui/computations?metric=tasks_by_status", "/ui/app/computations?metric=tasks_by_status"),
        ("/ui/computations/comp-1", "/ui/app/computations/comp-1"),
        ("/ui/computations/comp%201?from=memory", "/ui/app/computations/comp%201?from=memory"),
    ] {
        let resp = send(&app, get(from, None)).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "{from}");
        assert_eq!(resp.headers()[header::LOCATION], to, "{from}");
        assert_eq!(resp.headers()[header::VARY], "HX-Request", "{from}");
        assert!(resp.headers().get("hx-redirect").is_none(), "{from}");
    }

    // Classic pages set `<body hx-boost="true">`, so clicking an internal link
    // to a retired route sends `HX-Request: true` over XHR. Those redirects
    // must answer `200 OK` with an empty body and `HX-Redirect` (plus
    // `Vary: HX-Request`) so htmx performs a full page load of the React app
    // instead of swapping only `<body>` and skipping its `<head>` module script.
    for (from, to) in [
        ("/ui/tasks/42", "/ui/app/work?task=42"),
        ("/ui/tasks/42?view=board", "/ui/app/work?task=42&view=board"),
        ("/ui/plans/plan-alpha", "/ui/app/plans/plan-alpha"),
        ("/ui/plans/plan%20alpha?tab=steps", "/ui/app/plans/plan%20alpha?tab=steps"),
        ("/ui/delegations/17", "/ui/app/delegations/17"),
        ("/ui/delegations/17?from=run", "/ui/app/delegations/17?from=run"),
        ("/ui/agents", "/ui/app/agents"),
        ("/ui/agents?from=nav", "/ui/app/agents?from=nav"),
        ("/ui/messages", "/ui/app/messages"),
        ("/ui/messages?agent=builder-1&unread=1", "/ui/app/messages?agent=builder-1&unread=1"),
        ("/ui/memory/note-1", "/ui/app/memory/note-1"),
        ("/ui/memory/note%201?from=kg", "/ui/app/memory/note%201?from=kg"),
        ("/ui/kg", "/ui/app/kg"),
        ("/ui/kg?q=Billing&explain=1", "/ui/app/kg?q=Billing&explain=1"),
        ("/ui/kg/entities/ent-1", "/ui/app/kg/entities/ent-1"),
        (
            "/ui/kg/entities/Service%201?include_proposed=1",
            "/ui/app/kg/entities/Service%201?include_proposed=1",
        ),
        ("/ui/kg/review", "/ui/app/kg/review"),
        ("/ui/kg/graph?mode=khop&seed=ent-1", "/ui/app/kg/graph?mode=khop&seed=ent-1"),
        ("/ui/activity", "/ui/app/activity"),
        ("/ui/activity?channel_prefix=agent.task.&verify=1", "/ui/app/activity?channel_prefix=agent.task."),
        ("/ui/runs", "/ui/app/runs"),
        ("/ui/runs/run-1", "/ui/app/runs/run-1"),
        ("/ui/runs/run%201?tab=details", "/ui/app/runs/run%201?tab=details"),
        ("/ui/routines", "/ui/app/routines"),
        ("/ui/costs?group_by=session", "/ui/app/costs?group_by=session"),
        ("/ui/computations?metric=tasks_by_status", "/ui/app/computations?metric=tasks_by_status"),
        ("/ui/computations/comp-1", "/ui/app/computations/comp-1"),
    ] {
        let req = Request::get(from).header("hx-request", "true").body(Body::empty()).unwrap();
        let resp = send(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK, "hx {from}");
        assert_eq!(resp.headers()["hx-redirect"], to, "hx {from}");
        assert_eq!(resp.headers()[header::VARY], "HX-Request", "hx {from}");
        assert!(resp.headers().get(header::LOCATION).is_none(), "hx {from}");
        assert!(body_text(resp).await.is_empty(), "hx {from} body must be empty");
    }

    // All retired classic Work, KG, and Computation form POST routes are gone (404/405 with valid CSRF, 403 without).
    for retired in [
        "/ui/tasks",
        "/ui/tasks/1/update",
        "/ui/tasks/1/note",
        "/ui/tasks/1/comments",
        "/ui/tasks/1/dependencies",
        "/ui/tasks/1/dependencies/1/remove",
        "/ui/kg/review/facts/1",
        "/ui/kg/review/merges",
        "/ui/kg/review/ontology/publish",
        "/ui/computations/1/verify",
    ] {
        let no_csrf = send(&app, form(retired, None, None, None, "title=x")).await;
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN, "{retired} without CSRF");
        let with_csrf = send(&app, post(retired, "title=x")).await;
        assert!(
            matches!(with_csrf.status(), StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED),
            "{retired} should be retired, got {}",
            with_csrf.status()
        );
    }
}

#[tokio::test]
async fn a_gated_ui_write_parks_and_says_so() {
    let mut cfg = config();
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.approval_tools = vec!["kg_ontology_publish".into()];
    let (app, state) = app(cfg);
    call(
        &state,
        &builder(),
        "kg_ontology_propose",
        json!({ "class": { "name": "GatedClass", "parent": "Service", "description": "gated" } }),
    )
    .await
    .unwrap();
    // Classic form endpoint is retired (404 even with valid CSRF).
    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let retired = send(
        &app,
        form(
            "/ui/kg/review/ontology/publish",
            Some(OPERATOR_TOKEN),
            Some(&csrf),
            Some(&csrf),
            "kind=class&name=GatedClass",
        ),
    )
    .await;
    assert_eq!(retired.status(), StatusCode::NOT_FOUND);

    // The React review queue's tool call parks with 202 Accepted and the pending approval id.
    let resp = send(
        &app,
        post_json(
            "/api/tools/kg_ontology_publish",
            Some(OPERATOR_TOKEN),
            json!({ "kind": "class", "name": "GatedClass" }),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = body_json(resp).await;
    assert_eq!(body["error"], "approval_required", "{body}");
    assert_eq!(body["approval_id"], 1, "{body}");
    assert_eq!(approval_status(&state, 1), "pending");
}

#[tokio::test]
async fn profile_limits_show_as_section_errors() {
    let (app, _state) = app(config());
    // The operator profile has neither message_list nor agent_list.
    for tool in ["message_list", "agent_list"] {
        let denied =
            send(&app, post_json(&format!("/api/tools/{tool}"), Some(OPERATOR_TOKEN), json!({}))).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{tool}");
        assert_eq!(body_json(denied).await["reason_code"], "profile_denied", "{tool}");
    }
    for (from, to) in [
        ("/ui/work", "/ui/app/work"),
        ("/ui/plans", "/ui/app/plans"),
        ("/ui/agents", "/ui/app/agents"),
        ("/ui/messages", "/ui/app/messages"),
    ] {
        let resp = send(&app, get(from, Some(OPERATOR_TOKEN))).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "{from}");
        assert_eq!(resp.headers()[header::LOCATION], to, "{from}");
    }
}

// ---------------------------------------------------------------------------
// Compatibility API

#[tokio::test]
async fn api_tasks_has_the_sdk_shape() {
    let (app, state) = app(local_config());
    let me = local();
    call(&state, &me, "task_add", json!({ "title": "Open one", "project": "alpha" })).await.unwrap();
    let blocked =
        call(&state, &me, "task_add", json!({ "title": "Blocked one", "project": "beta" })).await.unwrap();
    call(&state, &me, "task_update", json!({ "id": blocked["id"], "status": "blocked" })).await.unwrap();
    let done =
        call(&state, &me, "task_add", json!({ "title": "Done one", "project": "alpha" })).await.unwrap();
    call(&state, &me, "task_update", json!({ "id": done["id"], "status": "done" })).await.unwrap();

    let v = body_json(send(&app, get("/api/tasks", None)).await).await;
    assert_eq!(v["total"], 2);
    assert_eq!(v["buckets"], json!({ "open": 1, "blocked": 1 }));
    assert_eq!(v["projects"], json!({ "alpha": 1, "beta": 1 }));
    assert_eq!(v["active"].as_array().unwrap().len(), 1);
    assert_eq!(v["active"][0]["title"], "Blocked one");
    assert!(v.get("completed").is_none());

    let v =
        body_json(send(&app, get("/api/tasks?project=alpha&completed_after=2000-01-01", None)).await).await;
    assert_eq!(v["total"], 1);
    assert_eq!(v["projects"], json!({ "alpha": 1, "beta": 1 }));
    assert_eq!(v["completed_after"], "2000-01-01T00:00:00+00:00");
    assert_eq!(v["completed"][0]["title"], "Done one");
    assert_eq!(v["completed_truncated"], false);

    let resp = send(&app, get("/api/tasks?completed_after=not-a-date", None)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn api_task_create_and_update_match_the_python_contract() {
    let (app, _state) = app(local_config());
    let resp =
        send(&app, post_json("/api/tasks", None, json!({ "title": "From the SDK", "priority": "high" })))
            .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created = body_json(resp).await;
    let id = created["id"].as_i64().unwrap();

    let resp = send(&app, post_json("/api/tasks", None, json!({ "title": "x", "bogus": 1 }))).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "unknown task_add field(s): bogus");

    let resp = send(
        &app,
        post_json(
            "/api/action/task",
            None,
            json!({ "id": id, "status": "blocked", "append_note": "waiting on review" }),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let row = body_json(resp).await;
    assert_eq!(row["id"], id);
    assert_eq!(row["status"], "blocked");
    assert!(row["notes"].as_str().unwrap().contains("waiting on review"));

    for (body, msg) in [
        (json!({ "status": "open" }), "missing task id"),
        (json!({ "id": "x" }), "invalid task id; expected integer"),
        (json!({ "id": id, "status": "nope" }), "invalid task status"),
        (json!({ "id": id, "archived": "false" }), "archived must be true or false"),
        (json!({ "id": id, "notes_append": "typo" }), "unknown task_update field(s): notes_append"),
        (json!({ "id": id, "append_note": " " }), "append_note must be a non-empty string"),
    ] {
        let resp = send(&app, post_json("/api/action/task", None, body.clone())).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
        let v = body_json(resp).await;
        assert!(v["error"].as_str().unwrap().starts_with(msg), "{body}: {v}");
    }

    let resp = send(&app, post_json("/api/action/task", None, json!({ "id": 999, "status": "done" }))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn gated_api_writes_return_the_pending_approval_shape() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_update".into()];
    let (app, state) = app(cfg);
    let id = call(&state, &local(), "task_add", json!({ "title": "Gate me" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let resp = send(&app, post_json("/api/action/task", None, json!({ "id": id, "priority": "high" }))).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let v = body_json(resp).await;
    assert_eq!(v["status"], "pending");
    assert_eq!(v["tool"], "task_update");
    assert_eq!(v["payload"], json!({ "id": id, "priority": "high" }));
    assert!(v["approval_id"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn api_approvals_resolve_detail_and_request() {
    let (app, state) = app(gated_config());
    let id = park(&state, "Via the SDK").await;

    let v = body_json(send(&app, get("/api/approvals", Some(OPERATOR_TOKEN))).await).await;
    assert_eq!(v["pending"][0]["id"], id);
    assert!(v["pending"][0].get("payload").is_none(), "the list strips payloads");
    assert_eq!(v["gated_tools"], json!(["task_add"]));
    // Conditional GET.
    let resp = send(&app, get("/api/approvals", Some(OPERATOR_TOKEN))).await;
    let etag = resp.headers()[header::ETAG].clone();
    let mut req = get("/api/approvals", Some(OPERATOR_TOKEN));
    req.headers_mut().insert(header::IF_NONE_MATCH, etag);
    assert_eq!(send(&app, req).await.status(), StatusCode::NOT_MODIFIED);

    let v = body_json(send(&app, get(&format!("/api/approvals/{id}"), Some(OPERATOR_TOKEN))).await).await;
    assert_eq!(v["payload"]["title"], "Via the SDK");
    assert_eq!(v["approver"]["may_approve"], "yes");
    assert_eq!(v["gate"]["kind"], "global_allowlist");
    assert_eq!(
        send(&app, get("/api/approvals/9999", Some(OPERATOR_TOKEN))).await.status(),
        StatusCode::NOT_FOUND
    );

    // Agents and unauthenticated callers cannot resolve.
    let body = json!({ "id": id, "decision": "approve" });
    assert_eq!(
        send(&app, post_json("/api/action/approval", None, body.clone())).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, post_json("/api/action/approval", Some(BUILDER_TOKEN), body.clone())).await.status(),
        StatusCode::FORBIDDEN
    );
    let resp = send(&app, post_json("/api/action/approval", Some(OPERATOR_TOKEN), body)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["id"], id);
    assert_eq!(v["status"], "approved");
    assert_eq!(v["resolved_by"], "operator");

    // Request-only: queues without running, and reports an existing pass.
    let payload = json!({ "title": "Queued ahead" });
    let req = json!({ "tool": "task_add", "payload": payload });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req.clone())).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let v = body_json(resp).await;
    assert_eq!(v["status"], "pending");
    let queued = v["approval_id"].as_i64().unwrap();
    let again =
        body_json(send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req.clone())).await)
            .await;
    assert_eq!(again["approval_id"], queued);
    send(&app, post_json("/api/action/approval", Some(OPERATOR_TOKEN), json!({ "id": queued }))).await;
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "approved");
    assert_eq!(approval_status(&state, queued), "approved", "requesting never consumes the pass");

    let resp =
        send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), json!({ "tool": "task_list" })))
            .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let resp = send(
        &app,
        post_json("/api/approvals/request", Some(BUILDER_TOKEN), json!({ "tool": "no_such_tool" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no enumeration through the request route");
    // A tool the requester's profile hides cannot be queued for a human.
    let resp = send(
        &app,
        post_json("/api/approvals/request", Some(BUILDER_TOKEN), json!({ "tool": "profile_activate" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn api_sessions_catalog_board_and_unbuilt_routes() {
    let (app, state) = app(local_config());
    call(&state, &local(), "session_start", json!({ "kind": "interactive", "agent": "builder-1" }))
        .await
        .unwrap();
    let t = call(&state, &local(), "task_add", json!({ "title": "On the board", "lane": "dispatch-ready" }))
        .await
        .unwrap();

    let v = body_json(send(&app, get("/api/sessions?status=open", None)).await).await;
    assert_eq!(v["sessions"][0]["agent"], "builder-1");
    assert_eq!(v["open"], 1);
    assert_eq!(v["total"], 1);

    let v = body_json(send(&app, get("/api/capability-catalog", None)).await).await;
    assert_eq!(v["available"], true);
    assert_eq!(v["status"], 200);
    let families = v["catalog"]["families"].as_array().unwrap();
    let tasks = families.iter().find(|f| f["id"] == "tasks").unwrap();
    assert!(tasks["tools"].as_array().unwrap().iter().any(|t| t == "task_add"));
    assert_eq!(v["meta"]["total_items"].as_u64().unwrap() as usize, state.registry.len());

    let v = body_json(send(&app, get("/api/board?lane=dispatch-ready", None)).await).await;
    let cols = v["columns"].as_array().unwrap();
    assert_eq!(cols.len(), 6);
    assert_eq!(cols[0]["status"], "open");
    assert_eq!(cols[0]["label"], "Backlog");
    assert_eq!(cols[0]["cards"][0]["id"], t["id"]);
    assert_eq!(cols[0]["cards"][0]["kind"], "task");
    assert_eq!(cols[5]["hidden_by_default"], true);
    assert_eq!(v["filters"]["lane"], "dispatch-ready");

    for uri in ["/api/runs", "/api/platform/manifest", "/api/platform/provenance-graph", "/api/evidence"] {
        assert_eq!(send(&app, get(uri, None)).await.status(), StatusCode::OK, "{uri}");
    }
    for uri in ["/api/work-products", "/api/platform/other-view"] {
        let resp = send(&app, get(uri, None)).await;
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "{uri}");
        let v = body_json(resp).await;
        assert_eq!(v["error"], "not_implemented");
        assert!(v["capability"].is_string());
    }
}

#[tokio::test]
async fn api_writes_refuse_cross_site_and_non_json_bodies() {
    let (app, _state) = app(local_config());

    // A cross-site page can send text/plain without a preflight; refuse it.
    let req = Request::post("/api/tasks")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(r#"{"title":"from another site"}"#))
        .unwrap();
    assert_eq!(send(&app, req).await.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let mut req = post_json("/api/tasks", None, json!({ "title": "x" }));
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
    req.headers_mut().insert(header::HOST, "localhost:8765".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    let mut req = post_json("/api/tasks", None, json!({ "title": "x" }));
    req.headers_mut().insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    // Same-origin JSON still works.
    let mut req = post_json("/api/tasks", None, json!({ "title": "same origin" }));
    req.headers_mut().insert(header::ORIGIN, "http://localhost:8765".parse().unwrap());
    req.headers_mut().insert(header::HOST, "localhost:8765".parse().unwrap());
    assert!(send(&app, req).await.status().is_success());
}

/// The bare address opens the Control Center, signed in or not; other unknown
/// paths still need a token.
#[tokio::test]
async fn the_bare_address_redirects_to_the_ui() {
    let mut cfg = config();
    cfg.enforce_auth = true;
    let (app, _) = app(cfg);
    for token in [None, Some(OPERATOR_TOKEN)] {
        let resp = send(&app, get("/", token)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/ui");
    }
    assert_eq!(send(&app, get("/dashboard", None)).await.status(), StatusCode::UNAUTHORIZED);
    let mut req = get("/", None);
    req.headers_mut().insert(header::HOST, "rebound.example.com".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_hosts_are_refused_for_api_and_ui() {
    let (app, _state) = app(local_config());
    for uri in ["/api/tasks", "/ui"] {
        let mut req = get(uri, None);
        req.headers_mut().insert(header::HOST, "rebound.example.com".parse().unwrap());
        assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    let mut req = get("/healthz", None);
    req.headers_mut().insert(header::HOST, "rebound.example.com".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Approval requests go through the same checks and projection as a call

const SECRET_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn approvals_containing(state: &AppState, needle: &str) -> i64 {
    let pattern = format!("%{needle}%");
    state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM approvals WHERE payload LIKE ?1 OR tool LIKE ?1",
                [pattern],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

#[tokio::test]
async fn an_approval_request_never_parks_a_secret_value() {
    let mut cfg = config();
    cfg.approval_tools = vec!["agent_token_issue".into(), "managed_secret_set".into()];
    cfg.managed_secret_key = Some(SECRET_KEY.to_string().into());
    let (app, state) = app(cfg);
    let value = "plain-token-value-0001-0123456789abcdef";
    let req = json!({
        "tool": "agent_token_issue",
        "payload": { "agent_label": "builder-2", "value": value, "note": "for the bench" },
    });
    let resp = send(&app, post_json("/api/approvals/request", Some(OPERATOR_TOKEN), req)).await;
    let status = resp.status();
    let text = body_text(resp).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    assert!(!text.contains(value), "the response echoes the secret: {text}");
    assert_eq!(approvals_containing(&state, "builder-2"), 1, "the request is parked");
    assert_eq!(approvals_containing(&state, value), 0, "a secret value landed in the approvals table");
    // It binds the projection the tool's own gate binds: a keyed
    // fingerprint and the length, never the value.
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["payload"]["agent_label"], "builder-2");
    assert!(v["payload"].get("value").is_none(), "{v}");
    assert_eq!(v["payload"]["value_bytes"], value.len());
    assert!(v["payload"]["value_fingerprint"].as_str().is_some_and(|f| f.len() == 32), "{v}");

    // A tool that gates in its handler binds values only it resolves; so
    // does managed_secret_set (a replacement is gated in the handler).
    for (tool, payload) in [
        ("managed_secret_delete", json!({ "name": "docs-token", "consumer": "mcp:docs" })),
        ("managed_secret_set", json!({ "name": "docs-token", "consumer": "mcp:docs", "value": value })),
    ] {
        let resp = send(
            &app,
            post_json(
                "/api/approvals/request",
                Some(OPERATOR_TOKEN),
                json!({ "tool": tool, "payload": payload }),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{tool}");
        assert!(body_text(resp).await.contains("call the tool"), "{tool}");
    }
    assert_eq!(approvals_containing(&state, value), 0);
}

#[tokio::test]
async fn an_approval_request_needs_a_gated_tool_and_valid_arguments() {
    let (app, state) = app(gated_config());
    // Nothing gates task_update: the settled contract is 409.
    let resp = send(
        &app,
        post_json(
            "/api/approvals/request",
            Some(BUILDER_TOKEN),
            json!({ "tool": "task_update", "payload": { "id": 1, "append_note": "x" } }),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    // The payload must be a call the tool accepts: unknown fields and
    // missing ones are refused before anything is parked.
    for payload in [json!({ "title": "x", "bogus": 1 }), json!({})] {
        let resp = send(
            &app,
            post_json(
                "/api/approvals/request",
                Some(BUILDER_TOKEN),
                json!({ "tool": "task_add", "payload": payload }),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{payload}");
    }
    // At most 16 KiB of payload.
    let big = json!({ "tool": "task_add", "payload": { "title": "x".repeat(17 * 1024) } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), big)).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // An unknown tool reads like a hidden one for a profile-bound caller.
    let resp = send(
        &app,
        post_json("/api/approvals/request", Some(BUILDER_TOKEN), json!({ "tool": "no_such_tool" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(approvals_containing(&state, "%"), 0, "nothing was parked");

    // The SDK's conformance tool: always gated with no configuration, gated
    // by the registry, and open to a developer token.
    let (app, state) = self::app(config());
    let req = json!({ "tool": "crew_intervene", "payload": { "session_id": "s-1", "message": "pause" } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let v = body_json(resp).await;
    assert_eq!(v["status"], "pending");
    assert_eq!(approval_status(&state, v["approval_id"].as_i64().unwrap()), "pending");
}

#[tokio::test]
async fn a_requested_pass_is_consumed_by_the_identical_call_and_not_by_its_requester() {
    let mut cfg = gated_config();
    cfg.approval_tools = vec!["task_add".into(), "task_list".into()];
    let (app, state) = app(cfg);
    let req = json!({ "tool": "task_add", "payload": { "title": "Planned ahead" } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let id = body_json(resp).await["approval_id"].as_i64().unwrap();
    let approve = json!({ "id": id, "decision": "approve" });
    assert_eq!(
        send(&app, post_json("/api/action/approval", Some(OPERATOR_TOKEN), approve)).await.status(),
        StatusCode::OK
    );
    call(&state, &builder(), "task_add", json!({ "title": "Planned ahead" })).await.unwrap();
    assert_eq!(approval_status(&state, id), "consumed");

    // Self-approval is refused: the operator's own request needs another human.
    let req = json!({ "tool": "task_list", "payload": {} });
    let resp = send(&app, post_json("/api/approvals/request", Some(OPERATOR_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let own = body_json(resp).await["approval_id"].as_i64().unwrap();
    let approve = json!({ "id": own, "decision": "approve" });
    assert_eq!(
        send(&app, post_json("/api/action/approval", Some(OPERATOR_TOKEN), approve)).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(approval_status(&state, own), "pending");
}

#[tokio::test]
async fn request_caps_name_the_cap_that_refused() {
    let (app, state) = app(gated_config());
    for i in 0..20 {
        let req = json!({ "tool": "task_add", "payload": { "title": format!("t{i}") } });
        let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
        assert_eq!(resp.status(), StatusCode::ACCEPTED, "{i}");
    }
    let req = json!({ "tool": "task_add", "payload": { "title": "one more" } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req.clone())).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(body_text(resp).await.contains("already open"));
    // An identical open request still answers with its row.
    let again = json!({ "tool": "task_add", "payload": { "title": "t0" } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), again)).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Requests the requester withdrew itself count toward the hourly cap.
    state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE approvals SET status = 'denied', resolved_by = requested_by WHERE requested_by = 'builder-1'",
                [],
            )?;
            for i in 0..40 {
                tx.execute(
                    "INSERT INTO approvals (tool, payload, requested_by, status, resolved_by, created_at, updated_at) \
                     VALUES ('task_add', ?1, 'builder-1', 'denied', 'builder-1', ?2, ?2)",
                    rusqlite::params![format!("{{\"title\":\"w{i}\"}}"), ua_core::time::now()],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(body_text(resp).await.contains("last hour"));
}

#[tokio::test]
async fn an_approval_request_meets_the_same_identity_checks_as_a_call() {
    let dir = std::env::temp_dir().join(format!(
        "ua-ui-overlay-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let overlay = |profile: &str| {
        let policy = dir.join(format!("{profile}.yaml"));
        std::fs::write(
            &policy,
            format!(
                "version: 1\nenabled: true\nprofile_defaults:\n  builder-1: {profile}\nrules:\n  - {{name: allow_all, type: tool, tool: \"*\", action: allow}}\n"
            ),
        )
        .unwrap();
        let mut cfg = config();
        cfg.policy_file = Some(policy);
        cfg.approval_tools = vec!["task_delete".into(), "task_add".into()];
        app(cfg).0
    };
    let add = json!({ "tool": "task_add", "payload": { "title": "x" } });
    // The overlay lowers builder-1 to reviewer, which cannot delete tasks.
    let reviewer = overlay("reviewer");
    let req = json!({ "tool": "task_delete", "payload": { "id": 1 } });
    let resp = send(&reviewer, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(resp).await["reason_code"], "profile_denied");
    // A reviewer may still add tasks, so the overlay is what refused above.
    let resp = send(&reviewer, post_json("/api/approvals/request", Some(BUILDER_TOKEN), add.clone())).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    // The route itself needs `approval_pending`, checked under the overlay
    // too: research does not have it, so it cannot use the route at all.
    let research = overlay("research");
    let resp = send(&research, post_json("/api/approvals/request", Some(BUILDER_TOKEN), add)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(body_text(resp).await.contains("not exposed by the active profile"));
    let _ = std::fs::remove_dir_all(&dir);

    // The prod-action check: a revoked agent cannot queue an always-gated call.
    let mut cfg = config();
    cfg.revoked_agents = vec!["builder-1".into()];
    let (app, state) = self::app(cfg);
    let req = json!({ "tool": "crew_intervene", "payload": { "session_id": "s-1", "message": "stop" } });
    let resp = send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), req)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(resp).await["reason_code"], "agent_revoked");
    assert_eq!(approvals_containing(&state, "%"), 0);
}

#[tokio::test]
async fn an_approval_request_honours_policy_rules() {
    let dir = std::env::temp_dir().join(format!(
        "ua-ui-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.yaml");
    std::fs::write(
        &policy,
        "version: 1\nenabled: true\nrules:\n  - name: lists-need-a-human\n    type: tool\n    tool: task_list\n    \
         action: require_approval\n  - name: no-adds\n    type: tool\n    tool: task_add\n    action: deny\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy);
    cfg.approval_tools = vec!["task_add".into()];
    let (app, _state) = app(cfg);

    // A policy require_approval rule gates the call, so it can be requested.
    let resp =
        send(&app, post_json("/api/approvals/request", Some(BUILDER_TOKEN), json!({ "tool": "task_list" })))
            .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    // A policy deny refuses the request, even for a tool in approval_tools.
    let resp = send(
        &app,
        post_json(
            "/api/approvals/request",
            Some(BUILDER_TOKEN),
            json!({ "tool": "task_add", "payload": { "title": "x" } }),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(resp).await["reason_code"], "policy_deny");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Sign out

/// The value of the `name` attribute's sibling `value` in the first
/// `<input ... name="{name}" ... value="...">` of `html`.
fn hidden_input(html: &str, name: &str) -> Option<String> {
    let at = html.find(&format!("name=\"{name}\""))?;
    let tag_start = html[..at].rfind('<')?;
    let tag_end = at + html[at..].find('>')?;
    let tag = &html[tag_start..tag_end];
    let v = tag.find("value=\"")? + "value=\"".len();
    Some(tag[v..v + tag[v..].find('"')?].to_string())
}

#[tokio::test]
async fn sign_out_is_a_post_form_with_the_session_csrf_token() {
    let hub = common::TestHub::new(common::config());
    let cookie = hub.sign_in("operator").await;
    let page = hub.send(common::get("/login/passkeys", Some(&cookie), None)).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = common::text_body(page).await;

    // No GET link to /logout (the route is POST-only), and no inline script.
    assert!(!html.contains("href=\"/logout\""), "sign out is still a GET link");
    assert!(!html.contains("onclick") && !html.contains("<script>"), "inline script in the layout");
    let form_at = html.find("action=\"/logout\"").expect("a sign-out form");
    let form = &html[html[..form_at].rfind("<form").unwrap()..];
    let form = &form[..form.find("</form>").unwrap()];
    assert!(form.contains("method=\"post\""), "{form}");
    assert!(form.contains("type=\"submit\""), "{form}");

    // The form carries the session's CSRF token, and submitting it ends the
    // session.
    let token = hidden_input(form, "csrf").expect("a csrf field");
    assert_eq!(token, hub.csrf(&cookie).await);
    let out = hub.send(common::form("/logout", &[("csrf", &token)], Some(&cookie))).await;
    assert!(out.status().is_redirection(), "{}", out.status());
    assert_eq!(common::location(&out), "/login");
    let after = hub.send(common::get("/api/whoami", Some(&cookie), None)).await;
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}

/// Another organization's approval answers every HTTP and UI surface
/// exactly as a missing id (`docs/organization.md`, the approvals family):
/// the queue, the detail, the inbox and both resolve routes. Every HTTP
/// caller resolves to the default organization today, so the
/// organization-B row is parked through the registry with a hand-built
/// organization-B caller.
#[tokio::test]
async fn another_organizations_approval_is_missing_over_http_and_the_ui() {
    let (app, state) = app(gated_config());
    state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let mine = park(&state, "Default request").await;
    // Distinctive ids, so a body compared with the id masked out differs
    // in nothing else.
    state
        .hub
        .db()
        .write(|tx| Ok(tx.execute("UPDATE sqlite_sequence SET seq = 7340000 WHERE name = 'approvals'", [])?))
        .unwrap();
    let org_b = Caller { org_id: "org-b".into(), ..builder() };
    let theirs = match call(&state, &org_b, "task_add", json!({ "title": "Org B request" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    assert_eq!(theirs, 7_340_001);
    let missing = 7_349_999;
    let same = |a: String, b: String| {
        assert_eq!(a.replace(&theirs.to_string(), "N"), b.replace(&missing.to_string(), "N"))
    };

    let v = body_json(send(&app, get("/api/approvals", Some(OPERATOR_TOKEN))).await).await;
    let ids: Vec<i64> = v["pending"].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect();
    assert_eq!(ids, [mine], "{v}");

    let detail = |id: i64| send(&app, get(&format!("/api/approvals/{id}"), Some(OPERATOR_TOKEN)));
    let (a, b) = (detail(theirs).await, detail(missing).await);
    assert_eq!((a.status(), b.status()), (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND));
    same(body_text(a).await, body_text(b).await);

    let action = |id: i64| {
        send(
            &app,
            post_json(
                "/api/action/approval",
                Some(OPERATOR_TOKEN),
                json!({ "id": id, "decision": "approve" }),
            ),
        )
    };
    let (a, b) = (action(theirs).await, action(missing).await);
    assert_eq!(a.status(), b.status());
    assert_eq!(a.status(), StatusCode::NOT_FOUND);
    same(body_text(a).await, body_text(b).await);

    let status: String = state
        .hub
        .db()
        .read(move |c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [theirs], |r| r.get(0))?))
        .unwrap();
    assert_eq!(status, "pending", "nothing resolved organization B's approval");
}

#[tokio::test]
async fn task_detail_loads_waits_on_and_blocks_past_2000_org_wide_edges() {
    let (app, state) = app(local_config());
    let me = local();

    // Seed >2,000 unrelated task dependency edges directly in graph_edges so
    // an org-wide dependency_list(limit=2000) would truncate before our target
    // task's edges.
    state
        .hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, \
                 asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at) \
                 VALUES ('tn-bulk-root', 'default', 'task', '100000', 'bulk root', 'org', \
                 'system', 'system', 'import', 'test:bulk', '{}', ?1, ?1)",
                [&now],
            )?;
            let mut node_stmt = tx.prepare(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, \
                 asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at) \
                 VALUES (?1, 'default', 'task', ?2, 'bulk', 'org', \
                 'system', 'system', 'import', 'test:bulk', '{}', ?3, ?3)",
            )?;
            let mut edge_stmt = tx.prepare(
                "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, \
                 weight, asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, \
                 valid_from, meta_json) \
                 VALUES (?1, 'default', ?2, 'tn-bulk-root', 'depends_on', '', 'active', 1.0, \
                 'system', 'system', ?3, 'import', 'test:bulk', ?3, ?4)",
            )?;
            for i in 1..=2005_i64 {
                let node_id = format!("tn-bulk-{i}");
                let ext_id = (100_000 + i).to_string();
                let edge_id = format!("te-bulk-{i}");
                let meta = format!("{{\"dependency_id\":{i}}}");
                node_stmt.execute(rusqlite::params![node_id, ext_id, now])?;
                edge_stmt.execute(rusqlite::params![edge_id, node_id, now, meta])?;
            }
            Ok(())
        })
        .unwrap();

    let prereq = call(&state, &me, "task_add", json!({ "title": "Prereq task" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let middle = call(&state, &me, "task_add", json!({ "title": "Middle task" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let downstream =
        call(&state, &me, "task_add", json!({ "title": "Downstream task" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();

    call(&state, &me, "dependency_add", json!({ "task_id": middle, "depends_on_task_id": prereq }))
        .await
        .unwrap();
    call(&state, &me, "dependency_add", json!({ "task_id": downstream, "depends_on_task_id": middle }))
        .await
        .unwrap();

    // Sanity check: org-wide dependency_list(limit=2000) is indeed truncated
    // and omits the newly added edges.
    let listed = call(&state, &me, "dependency_list", json!({ "limit": 2000 })).await.unwrap();
    assert_eq!(listed["truncated"], true);
    assert!(
        !listed["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["task_id"] == middle || e["depends_on_task_id"] == middle),
        "org-wide list should have truncated before middle's edges"
    );

    // React TaskDrawer loads `waits_on` via `dependency_list(task_id=middle)` and
    // `blocks` via `graph_neighbors` — both find `middle`'s edges past 2,000 org-wide edges.
    let waits = call(&state, &me, "dependency_list", json!({ "task_id": middle })).await.unwrap();
    assert!(
        waits["dependencies"].as_array().unwrap().iter().any(|e| e["depends_on_task_id"] == prereq),
        "missing waits_on edge: {waits}"
    );
    let neighbors = call(
        &state,
        &me,
        "graph_neighbors",
        json!({
            "kind": "task",
            "external_id": middle.to_string(),
            "direction": "in",
            "edge_kinds": ["depends_on"],
            "limit": 200
        }),
    )
    .await
    .unwrap();
    let downstream_str = downstream.to_string();
    assert!(
        neighbors["neighbors"].as_array().unwrap().iter().any(|n| {
            n["node"]["external_id"] == downstream_str.as_str() || n["external_id"] == downstream_str.as_str()
        }),
        "missing blocks edge: {neighbors}"
    );
    // Legacy `/ui/tasks/{middle}` redirects cleanly to `/ui/app/work?task={middle}`.
    let resp = send(&app, get(&format!("/ui/tasks/{middle}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/work?task={middle}"));
}

/// Slice M2: a Control Center session holds one membership. The hub owner
/// signed in to the default organization sees its pending approval in the
/// inbox; switched to its membership in organization B, the same person
/// does not, and once that membership is removed the browser is sent back
/// to sign in.
#[tokio::test]
async fn a_switched_session_sees_only_its_organizations_inbox() {
    let mut cfg = common::config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg.profiles.insert("operator".into(), "operator".into());
    let hub = common::TestHub::new(cfg);
    let mine = park(&hub.state, "Default-only request").await;
    let cookie = hub.sign_in("operator").await;
    let approvals = |cookie: String| {
        let hub = &hub;
        async move { hub.send(common::get("/api/approvals", Some(&cookie), None)).await }
    };
    let resp = approvals(cookie.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = common::json_body(resp).await;
    assert_eq!(v["pending"].as_array().unwrap().len(), 1);
    assert_eq!(v["pending"][0]["id"], mine);

    let user: String = hub
        .state
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT user_id FROM org_bootstrap", [], |r| r.get(0))?))
        .unwrap();
    let u = user.clone();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', '[\"reviewer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('org-b', ?1, 'operator', 'org_owner', 'operator', '2026-01-01T00:00:00+00:00')",
                [u],
            )?;
            Ok(())
        })
        .unwrap();
    let csrf = hub.csrf(&cookie).await;
    let resp =
        hub.send(common::form("/login/switch", &[("org", "org-b"), ("csrf", &csrf)], Some(&cookie))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let b = common::session_cookie(&resp).unwrap();
    let resp = approvals(b.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = common::json_body(resp).await;
    assert_eq!(v["pending"].as_array().unwrap().len(), 0);

    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute("DELETE FROM org_memberships WHERE org_id = 'org-b' AND user_id = ?1", [user])?;
            Ok(())
        })
        .unwrap();
    let page = hub.send(common::get("/ui/app/approvals", Some(&b), None)).await;
    assert!(page.status().is_redirection(), "{}", page.status());
    assert!(common::location(&page).starts_with("/login?next="));
}

fn task_count(state: &AppState) -> i64 {
    state.hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?)).unwrap()
}

/// A signed-in browser (cookie session, no bearer) posting to `/ui`: the
/// session's CSRF token, in the `X-CSRF-Token` header or in a no-JS `_csrf`
/// form field, is the one `ui::csrf::protect` expects; a wrong or missing
/// token is refused (#2938). Valid-token pass-through is exercised against a
/// small `/ui/_csrf_probe` handler wrapped in the identical production
/// middleware stack now that all classic `/ui` POST forms are retired.
#[tokio::test]
async fn a_cookie_session_posts_to_the_ui_with_the_token_its_page_renders() {
    let mut cfg = common::config();
    cfg.profiles.insert("operator".into(), "coordinator".into());
    let hub = common::TestHub::new(cfg);
    let probe = csrf_probe_router(hub.state.clone());
    let cookie = hub.sign_in("operator").await;
    let session_token = hub.csrf(&cookie).await;

    let page = hub.send(common::get("/ui/app", Some(&cookie), None)).await;
    assert_eq!(page.status(), StatusCode::OK);
    // A session needs no `ua_csrf` cookie: its own token is the one checked.
    assert!(
        !page.headers().get_all(header::SET_COOKIE).iter().any(|v| v.as_bytes().starts_with(b"ua_csrf=")),
        "a session page set a ua_csrf cookie"
    );
    let hx = session_token.clone();

    let post = |header_token: Option<&str>, body: &str| {
        let mut b = Request::post("/ui/_csrf_probe")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookie.as_str())
            .header(header::HOST, "hub.example.com")
            .header(header::ORIGIN, common::BASE);
        if let Some(t) = header_token {
            b = b.header("x-csrf-token", t);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };

    // (a) htmx: the header token from the page.
    let resp = send(&probe, post(Some(&hx), "kind=class&name=SessionHtmxClass")).await;
    let status = resp.status();
    assert_eq!(status, StatusCode::OK, "{}", common::text_body(resp).await);
    // (b) no JavaScript: only the `_csrf` form field with the session's token.
    let resp = send(&probe, post(None, &format!("kind=class&name=SessionFormClass&_csrf={hx}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // (c) a wrong token, in the header or the field.
    let wrong = "x".repeat(session_token.len());
    assert_eq!(
        send(&probe, post(Some(&wrong), "kind=class&name=Wrong")).await.status(),
        StatusCode::FORBIDDEN
    );
    let resp = send(&probe, post(None, &format!("kind=class&name=Wrong&_csrf={wrong}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A wrong header is not rescued by a right field.
    let resp = send(&probe, post(Some(&wrong), &format!("kind=class&name=Wrong&_csrf={hx}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // The double-submit cookie scheme does not apply to a session: a
    // matching `ua_csrf` cookie and header are still refused.
    let double = "c".repeat(64);
    let mut req = post(Some(&double), "kind=class&name=DoubleSubmit");
    req.headers_mut().insert(header::COOKIE, format!("{cookie}; ua_csrf={double}").parse().unwrap());
    assert_eq!(send(&probe, req).await.status(), StatusCode::FORBIDDEN);
    // (d) no token at all.
    assert_eq!(send(&probe, post(None, "kind=class&name=Missing")).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        send(&probe, post(Some(""), "kind=class&name=Empty&_csrf=")).await.status(),
        StatusCode::FORBIDDEN
    );
    // The right token from another site: the origin check still runs.
    let mut req = post(Some(&hx), "kind=class&name=CrossSite");
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    assert_eq!(send(&probe, req).await.status(), StatusCode::FORBIDDEN);

    // No `/ui` path (including retired POSTs and static files) takes a cookie
    // session write without the token, and the refusal is `protect`'s (an HTML
    // page), not the auth middleware's JSON `missing or wrong X-CSRF-Token`,
    // which `/ui` no longer uses.
    for uri in [
        "/ui/kg/review/facts/1",
        "/ui/kg/review/merges",
        "/ui/kg/review/ontology/publish",
        "/ui/static/x",
        "/ui/nope",
        "/ui/computations/1/verify",
    ] {
        let resp =
            hub.send(common::form(uri, &[("title", "x"), ("decision", "approve")], Some(&cookie))).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        let body = common::text_body(resp).await;
        assert!(body.contains("missing or invalid CSRF token"), "{uri}: {body}");
    }

    // A multipart body is never searched for `_csrf`: only the header or a
    // urlencoded field counts.
    let boundary = "XyZb0undary";
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{hx}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nMultipart\r\n--{boundary}--\r\n"
    );
    let req = Request::post("/ui/_csrf_probe")
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .header(header::COOKIE, cookie.as_str())
        .body(Body::from(multipart))
        .unwrap();
    let resp = send(&probe, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing or invalid CSRF token"));

    // (e) `/api` is unchanged: a cookie request needs the header.
    let api = |token: Option<&str>| {
        let mut h: Vec<(&str, &str)> = vec![("cookie", cookie.as_str())];
        if let Some(t) = token {
            h.push(("x-csrf-token", t));
        }
        common::post_json("/api/tools/task_list", &json!({}), &h)
    };
    assert_eq!(hub.send(api(None)).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(hub.send(api(Some(&wrong))).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(hub.send(api(Some(&session_token))).await.status(), StatusCode::OK);
}

/// A `/ui` request with both a bearer token and a session cookie
/// authenticates as the bearer, so the session's token does not count: the
/// `ua_csrf` double-submit check applies, as for any bearer request (#2938).
#[tokio::test]
async fn a_bearer_with_a_session_cookie_uses_the_double_submit_check() {
    let mut cfg = common::config();
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.agent_tokens = Some(SecretString::from(format!("operator:{OPERATOR_TOKEN}")));
    let hub = common::TestHub::new(cfg);
    let probe = csrf_probe_router(hub.state.clone());
    let cookie = hub.sign_in("operator").await;
    let session_token = hub.csrf(&cookie).await;
    let uri = "/ui/_csrf_probe";
    let submit = |cookies: String, header_token: Option<&str>, body: String| {
        let mut b = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
            .header(header::COOKIE, cookies);
        if let Some(t) = header_token {
            b = b.header("x-csrf-token", t);
        }
        b.body(Body::from(body)).unwrap()
    };

    // The session's token, in the header or the field, without a `ua_csrf`
    // cookie: refused.
    let resp =
        send(&probe, submit(cookie.clone(), Some(&session_token), "kind=class&name=BearerClass".into()))
            .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing CSRF cookie"));
    let resp = send(
        &probe,
        submit(cookie.clone(), None, format!("kind=class&name=BearerClass&_csrf={session_token}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A `ua_csrf` cookie with the session's token presented: refused.
    let double = "d".repeat(64);
    let both = format!("{cookie}; ua_csrf={double}");
    let resp =
        send(&probe, submit(both.clone(), Some(&session_token), "kind=class&name=BearerClass".into())).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing or invalid CSRF token"));

    // The double-submit pair is what passes, as the bearer (header or form field).
    let resp = send(&probe, submit(both.clone(), Some(&double), "kind=class&name=BearerClass".into())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(&probe, submit(both, None, format!("kind=class&name=BearerClass&_csrf={double}"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Runs and routines

/// A verified human with no profile limits, the caller that may add and fire
/// routines.
fn human() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn start_session(state: &AppState, agent: &str, task_id: Option<i64>) -> String {
    let mut args = json!({ "kind": "interactive", "agent": agent });
    if let Some(t) = task_id {
        args["task_id"] = json!(t);
    }
    call(state, &local(), "session_start", args).await.unwrap()["session_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_run_lists_and_its_detail_links_the_task() {
    let (app, state) = app(local_config());
    let task = call(&state, &local(), "task_add", json!({ "title": "Run me" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let sid = start_session(&state, "builder-1", Some(task)).await;

    // Legacy classic /ui/runs and /ui/runs/{id} redirect to the React app.
    let resp = send(&app, get("/ui/runs", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/runs");
    let resp = send(&app, get(&format!("/ui/runs/{sid}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/runs/{sid}"));

    // Underlying governed tool calls backing the React Runs views list the run
    // and link it back to its task.
    let list_resp = send(&app, post_json("/api/tools/run_list", None, json!({ "limit": 200 }))).await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
    let listed = list_json["runs"].as_array().expect("runs array");
    assert!(listed.iter().any(|r| r["run_id"] == sid && r["task_id"] == task), "{list_json}");

    let detail_resp = send(&app, post_json("/api/tools/run_get", None, json!({ "run_id": sid }))).await;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_json = body_json(detail_resp).await;
    assert_eq!(detail_json["run"]["task_id"], task, "{detail_json}");
    assert_eq!(detail_json["run"]["agent"], "builder-1", "{detail_json}");
    assert!(detail_json["run"].get("session_kind").is_some(), "{detail_json}");

    // An unknown id is the tool's not-found.
    let resp = send(&app, post_json("/api/tools/run_get", None, json!({ "run_id": "no-such-run" }))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(body_text(resp).await.contains("unknown run"));
}

#[tokio::test]
async fn run_filters_narrow_the_list() {
    let (app, state) = app(local_config());
    let mine = start_session(&state, "builder-1", None).await;
    let theirs = start_session(&state, "builder-2", None).await;
    call(&state, &local(), "session_end", json!({ "session_id": theirs, "status": "failed" })).await.unwrap();

    // Legacy /ui/runs preserves filter query parameters across the redirect.
    let redir = send(&app, get("/ui/runs?agent=builder-1&status=failed&kind=dispatch", None)).await;
    assert_eq!(redir.status(), StatusCode::FOUND);
    assert_eq!(redir.headers()[header::LOCATION], "/ui/app/runs?agent=builder-1&status=failed&kind=dispatch");

    let list = |args: Value| {
        let app = app.clone();
        async move {
            let resp = send(&app, post_json("/api/tools/run_list", None, args)).await;
            assert_eq!(resp.status(), StatusCode::OK);
            body_json(resp).await
        }
    };
    let ids = |v: &Value| -> Vec<String> {
        v["runs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["run_id"].as_str().map(str::to_string))
            .collect()
    };

    let all = list(json!({ "limit": 200 })).await;
    assert!(ids(&all).contains(&mine) && ids(&all).contains(&theirs), "{all}");
    assert!(
        all["runs"].as_array().unwrap().iter().any(|r| r["run_id"] == theirs && r["status"] == "failed"),
        "{all}"
    );

    let by_agent = list(json!({ "limit": 200, "agent": "builder-1" })).await;
    assert!(ids(&by_agent).contains(&mine) && !ids(&by_agent).contains(&theirs), "{by_agent}");

    let by_kind = list(json!({ "limit": 200, "kind": "dispatch" })).await;
    assert!(ids(&by_kind).is_empty(), "{by_kind}");
}

#[tokio::test]
async fn routines_show_their_newest_fire_receipts() {
    let mut cfg = local_config();
    cfg.routines_enabled = true;
    let (app, state) = app(cfg);
    let me = human();
    let id = call(&state, &me, "routine_add", json!({ "title": "Nightly <sweep>", "trigger": "api" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let fire = call(&state, &me, "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-1" }))
        .await
        .unwrap();
    assert_eq!(fire["status"], "created", "{fire}");
    let task = fire["task_id"].as_i64().unwrap();
    let quiet = call(&state, &me, "routine_add", json!({ "title": "Quiet one", "trigger": "webhook" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    call(&state, &me, "routine_pause", json!({ "routine_id": quiet })).await.unwrap();

    // Legacy /ui/routines redirects 302 to React /ui/app/routines.
    let resp = send(&app, get("/ui/routines", None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/routines");

    // Governed `routine_list` backing the React Routines view returns active + paused
    // routines with their newest fire receipts and created task links.
    let resp = send(
        &app,
        post_json("/api/tools/routine_list", None, json!({ "include_paused": true, "recent_runs": 5 })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    let routines = json["routines"].as_array().expect("routines array");
    let nightly = routines.iter().find(|r| r["title"] == "Nightly <sweep>").expect("nightly routine");
    assert_eq!(nightly["paused"], json!(0), "{nightly}");
    let fires = nightly["recent_runs"].as_array().expect("recent_runs");
    assert!(fires.iter().any(|f| f["status"] == "created" && f["task_id"] == task), "{nightly}");

    let paused = routines.iter().find(|r| r["title"] == "Quiet one").expect("quiet routine");
    assert_eq!(paused["paused"], json!(1), "{paused}");
    assert!(paused["recent_runs"].as_array().expect("recent_runs").is_empty(), "{paused}");
}

#[tokio::test]
async fn refused_run_and_routine_reads_show_the_refusal() {
    let mut cfg = config();
    // A profile without the run tools.
    cfg.profiles.insert("builder-1".into(), "research".into());
    let (app, state) = app(cfg);
    let sid = start_session(&state, "builder-1", None).await;

    // The operator profile reads runs and routines (task #2936); research reads neither.
    let resp = send(&app, post_json("/api/tools/routine_list", Some(OPERATOR_TOKEN), json!({}))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(&app, post_json("/api/tools/routine_list", Some(BUILDER_TOKEN), json!({}))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(body_text(resp).await.contains("routine_list"));

    let resp = send(&app, post_json("/api/tools/run_list", Some(OPERATOR_TOKEN), json!({}))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains(&sid));

    let resp = send(&app, post_json("/api/tools/run_list", Some(BUILDER_TOKEN), json!({}))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_text(resp).await;
    assert!(body.contains("run_list"), "{body}");
    assert!(!body.contains(&sid));

    let resp =
        send(&app, post_json("/api/tools/run_get", Some(BUILDER_TOKEN), json!({ "run_id": sid }))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_text(resp).await;
    assert!(body.contains("run_get"), "{body}");
    assert!(!body.contains("session_kind"));
}

#[tokio::test]
async fn first_task_preview_redirect_skips_board_reads() {
    let (app, state) = app(local_config());
    let reads = || -> i64 {
        state
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM tool_calls WHERE tool='task_list'", [], |r| r.get(0))?)
            })
            .unwrap()
    };
    let preview = send(&app, get("/ui/work?example=welcome", None)).await;
    assert_eq!(preview.status(), StatusCode::FOUND);
    assert_eq!(preview.headers()[header::LOCATION], "/ui/app/work?example=welcome");
    assert_eq!(reads(), 0);
    assert_eq!(task_count(&state), 0);
}

#[tokio::test]
async fn two_assistants_can_draft_and_review_from_the_task_number_alone() {
    let (app, state) = app(local_config());
    let created = call(
        &state,
        &local(),
        "task_add",
        json!({ "title": "Welcome message", "notes": "Bring a notebook" }),
    )
    .await
    .unwrap();
    let tid = created["id"].as_i64().unwrap();
    let writer = builder();
    let reviewer = Caller { label: "reviewer-2".into(), ..builder() };
    let list = json!({"action":"list","params":{"task_id":tid}});
    for agent in [&writer, &reviewer] {
        let packet = call(&state, agent, "session_packet", json!({"task_id":tid})).await.unwrap();
        assert_eq!(packet["task"]["notes"], "Bring a notebook");
        assert_eq!(packet["labels"]["transcript_included"], false);
    }
    let initial = call(&state, &writer, "task_comment", list.clone()).await.unwrap();
    assert_eq!(initial["comments"], json!([]));
    let write = json!({"action":"append","params":{"task_id":tid,"body":"Welcome to our session!"}});
    call(&state, &writer, "task_comment", write).await.unwrap();
    let comments = call(&state, &reviewer, "task_comment", list.clone()).await.unwrap();
    let draft = &comments["comments"][0];
    assert_eq!(draft["author"], writer.label);
    assert_eq!(draft["body"], "Welcome to our session!");
    let review = json!({"action":"append","params":{
        "task_id":tid,"parent_comment_id":draft["id"],"body":"Add the notebook reminder."
    }});
    call(&state, &reviewer, "task_comment", review).await.unwrap();
    let other = Caller { org_id: "other".into(), ..builder() };
    assert!(call(&state, &other, "task_comment", list).await.is_err());
    assert!(call(&state, &other, "session_packet", json!({"task_id":tid})).await.is_err());
    let resp = send(&app, get(&format!("/ui/tasks/{tid}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], format!("/ui/app/work?task={tid}"));
}

#[tokio::test]
async fn control_center_summary_cards_match_metric_registry_and_work_chips_exclude_archived_and_parked() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    let (router, state) = app(cfg);

    // Seed 2 active open tasks in project "alpha" (1 high, 1 low), plus an archived
    // open+done task and a parked open task (all in project "alpha", priority "high")
    // that `task_list` excludes.
    state
        .hub
        .db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, org_id) \
                 VALUES ('A1', 'open', 'high', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', 'default')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, org_id) \
                 VALUES ('A2', 'open', 'low', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', 'default')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, archived_at, org_id) \
                 VALUES ('ArchivedOpen', 'open', 'high', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T01:00:00+00:00', 'default')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, archived_at, org_id) \
                 VALUES ('ArchivedDone', 'done', 'high', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T01:00:00+00:00', 'default')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, parked_at, org_id) \
                 VALUES ('ParkedOpen', 'open', 'high', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T01:00:00+00:00', 'default')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let _aid = park(&state, "Gate me").await;

    // GET /api/approvals pending list reflects the live `approval_pending` queue count (= 1).
    let approvals_json = body_json(send(&router, get("/api/approvals", None)).await).await;
    assert_eq!(approvals_json["pending"].as_array().unwrap().len(), 1, "{approvals_json}");

    // React Work backs onto `task_list`, which excludes archived and parked tasks.
    let listed = call(&state, &local(), "task_list", json!({ "project": "alpha" })).await.unwrap();
    let titles: Vec<&str> =
        listed["tasks"].as_array().unwrap().iter().filter_map(|t| t["title"].as_str()).collect();
    assert_eq!(titles.len(), 2, "{listed}");
    assert!(!titles.contains(&"ArchivedOpen") && !titles.contains(&"ParkedOpen"), "{listed}");

    // Restricted profile (`public`, which denies `metric_query`) still loads /ui/app/approvals 200 OK.
    let mut cfg = config();
    cfg.enforce_auth = true;
    cfg.profiles.insert("pub-viewer".into(), "public".into());
    cfg.agent_tokens = Some(SecretString::from("pub-viewer:pub-tok-0001".to_string()));
    let (auth_router, _auth_state) = app(cfg);
    let resp = send(&auth_router, get("/ui/app/approvals", Some("pub-tok-0001"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn slice2_control_center_computation_attestation_badges_refusal_and_csrf_verify() {
    let mut cfg = local_config();
    cfg.profiles.insert("rev-1".into(), "reviewer".into());
    cfg.agent_tokens = Some(SecretString::from("rev-1:rev-tok-0001".to_string()));
    let (router, state) = app(cfg);
    let op = local();

    // Seed tasks + execute verified, stale, pending, and failed (tampered sentinel) computations.
    // The sentinel is 15 digits so that a random CSRF token or digest on the page cannot contain it (#3383).
    state.registry.call(&state.hub, &op, "task_add", json!({ "title": "T1" })).await.unwrap();
    let v_exec = state
        .registry
        .call(&state.hub, &op, "computation_execute", json!({ "metric": "tasks_by_status" }))
        .await
        .unwrap();
    let cid_verified = v_exec["computation_id"].as_str().unwrap().to_string();

    // Execute a verified receipt with an old `as_of` (> 90 days before now) so
    // BuiltinDefinitionResolver legitimately classifies it as `stale` without mutating SQLite.
    let _s_exec = state
        .registry
        .call(
            &state.hub,
            &op,
            "computation_execute",
            json!({ "metric": "approval_queue_pending", "as_of": "2020-01-01T00:00:00+00:00" }),
        )
        .await
        .unwrap();

    let p_exec = state
        .registry
        .call(&state.hub, &op, "computation_execute", json!({ "metric": "tasks_by_status", "verify": false }))
        .await
        .unwrap();
    let cid_pending = p_exec["computation_id"].as_str().unwrap().to_string();

    let f_exec = state
        .registry
        .call(
            &state.hub,
            &op,
            "computation_execute",
            json!({ "metric": "approval_queue_pending", "verify": false }),
        )
        .await
        .unwrap();
    let cid_failed = f_exec["computation_id"].as_str().unwrap().to_string();
    state
        .hub
        .db()
        .write_async({
            let cid_failed = cid_failed.clone();
            move |tx| {
                tx.execute(
                    "UPDATE computation_receipts SET result_json = '[{\"dimensions\":{},\"value\":987654321987654}]' \
                     WHERE computation_id = ?1",
                    [cid_failed],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
    let f_verdict = state
        .registry
        .call(&state.hub, &op, "computation_verify", json!({ "computation_id": cid_failed }))
        .await
        .unwrap();
    assert_eq!(f_verdict["status"], json!("failed"));

    // Save a memory note citing the verified computation so /ui/memory/{id} renders the link.
    let note = state
        .registry
        .call(
            &state.hub,
            &op,
            "memory_save",
            json!({
                "title": "Metric note",
                "content": "See computation.",
                "evidence": [format!("computation:{cid_verified}")],
            }),
        )
        .await
        .unwrap();
    let note_id = note["id"].as_str().unwrap().to_string();

    let csrf_tok = csrf_cookie(&router, None).await;

    // 1. Legacy /ui/computations redirects 302 to React /ui/app/computations, and
    //    `POST /api/tools/computation_list` returns all 4 states without leaking tampered sentinel.
    let redir = send(&router, get("/ui/computations", None)).await;
    assert_eq!(redir.status(), StatusCode::FOUND);
    assert_eq!(redir.headers()[header::LOCATION], "/ui/app/computations");
    let list_resp =
        send(&router, post_json("/api/tools/computation_list", None, json!({ "limit": 25 }))).await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = body_text(list_resp).await;
    let list_json: Value = serde_json::from_str(&list_body).unwrap();
    let comps = list_json["computations"].as_array().expect("computations array");
    assert!(
        comps.iter().any(|c| c["computation_id"] == cid_verified && c["attestation_status"] == "verified")
    );
    assert!(comps.iter().any(|c| c["attestation_status"] == "stale"));
    assert!(comps.iter().any(|c| c["computation_id"] == cid_pending && c["attestation_status"] == "pending"));
    assert!(
        comps.iter().any(|c| c["computation_id"] == cid_failed && c["attestation_status"] == "failed"),
        "{list_json}"
    );
    assert!(
        !list_body.contains("987654321987654"),
        "failed tampered value must NEVER appear in computation_list: {list_body}"
    );

    // 2. Legacy /ui/computations/{failed} redirects 302; `computation_get` reports
    //    tampered_receipt failure and never leaks sentinel or result_salt.
    let f_redir = send(&router, get(&format!("/ui/computations/{cid_failed}"), None)).await;
    assert_eq!(f_redir.status(), StatusCode::FOUND);
    assert_eq!(f_redir.headers()[header::LOCATION], format!("/ui/app/computations/{cid_failed}"));
    let f_resp = send(
        &router,
        post_json(
            "/api/tools/computation_get",
            None,
            json!({ "computation_id": cid_failed, "include_rows": true }),
        ),
    )
    .await;
    assert_eq!(f_resp.status(), StatusCode::OK);
    let f_body = body_text(f_resp).await;
    let f_json: Value = serde_json::from_str(&f_body).unwrap();
    assert_eq!(f_json["attestation_status"], json!("failed"), "{f_body}");
    assert_eq!(f_json["mismatch_code"], json!("tampered_receipt"), "{f_body}");
    assert!(!f_body.contains("result_salt"), "computation_get must never leak result_salt: {f_body}");

    // 3. Unknown computation -> 404 from computation_get.
    let miss = send(
        &router,
        post_json(
            "/api/tools/computation_get",
            None,
            json!({ "computation_id": "01MISSING000000000000000000", "include_rows": true }),
        ),
    )
    .await;
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);

    // 4. Legacy /ui/memory/{id} redirects 302 to /ui/app/memory/{id} and memory_get carries the computation evidence link.
    let m_resp = send(&router, get(&format!("/ui/memory/{note_id}"), None)).await;
    assert_eq!(m_resp.status(), StatusCode::FOUND);
    assert_eq!(m_resp.headers()[header::LOCATION], format!("/ui/app/memory/{note_id}"));
    let note_json = state
        .registry
        .call(&state.hub, &op, "memory_get", json!({ "id": note_id, "count_access": false }))
        .await
        .unwrap();
    let evidence = note_json["evidence"].as_array().expect("memory_get returns evidence");
    assert!(
        evidence.iter().any(|v| v.as_str() == Some(&format!("computation:{cid_verified}"))),
        "memory_get evidence must link to verified computation: {note_json}"
    );

    // 5. Reviewer profile is refused `computation_verify` (403); legacy POST /ui/computations/{id}/verify
    //    is retired (403 without CSRF, 404/405 with valid CSRF); governed `POST /api/tools/computation_verify`
    //    verifies `cid_pending` cleanly.
    let mut rev_cfg = config();
    rev_cfg.enforce_auth = true;
    rev_cfg.profiles.insert("rev-1".into(), "reviewer".into());
    rev_cfg.agent_tokens = Some(SecretString::from("rev-1:rev-tok-0001".to_string()));
    let (rev_router, _) = app(rev_cfg);
    let rev_verify = send(
        &rev_router,
        post_json(
            "/api/tools/computation_verify",
            Some("rev-tok-0001"),
            json!({ "computation_id": cid_pending }),
        ),
    )
    .await;
    assert_eq!(rev_verify.status(), StatusCode::FORBIDDEN, "reviewer must be refused computation_verify");

    let no_csrf = send(
        &router,
        form(
            &format!("/ui/computations/{cid_pending}/verify"),
            None,
            Some(&csrf_tok),
            None,
            "return_to=/ui/computations",
        ),
    )
    .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let retired_verify = send(
        &router,
        form(
            &format!("/ui/computations/{cid_pending}/verify"),
            None,
            Some(&csrf_tok),
            None,
            &format!("_csrf={csrf_tok}&return_to=/ui/computations/{cid_pending}"),
        ),
    )
    .await;
    assert!(
        matches!(retired_verify.status(), StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED),
        "retired verify POST returned {}",
        retired_verify.status()
    );

    let ok_verify = send(
        &router,
        post_json("/api/tools/computation_verify", None, json!({ "computation_id": cid_pending })),
    )
    .await;
    assert_eq!(ok_verify.status(), StatusCode::OK);
    let v_json = body_json(ok_verify).await;
    assert_eq!(v_json["status"], json!("verified"), "{v_json}");

    let verified_after = send(
        &router,
        post_json(
            "/api/tools/computation_get",
            None,
            json!({ "computation_id": cid_pending, "include_rows": true }),
        ),
    )
    .await;
    assert_eq!(verified_after.status(), StatusCode::OK);
    assert_eq!(body_json(verified_after).await["attestation_status"], json!("verified"));
}

#[tokio::test]
async fn slice2_computations_fail_closed_on_post_verify_tamper() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    let (router, state) = app(cfg);
    let op = local();

    let t_exec = state
        .registry
        .call(&state.hub, &op, "computation_execute", json!({ "metric": "approval_queue_pending" }))
        .await
        .unwrap();
    let cid_tampered = t_exec["computation_id"].as_str().unwrap().to_string();
    state
        .hub
        .db()
        .write_async({
            let cid = cid_tampered.clone();
            move |tx| {
                tx.execute(
                    "UPDATE computation_receipts SET result_json = '[{\"dimensions\":{},\"value\":987654321987654}]' \
                     WHERE computation_id = ?1",
                    [cid],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();

    let list_body = body_text(
        send(&router, post_json("/api/tools/computation_list", None, json!({ "limit": 25 }))).await,
    )
    .await;
    assert!(!list_body.contains("987654321987654"), "tampered value leaked in computation_list: {list_body}");

    let detail_resp = send(
        &router,
        post_json(
            "/api/tools/computation_get",
            None,
            json!({ "computation_id": cid_tampered, "include_rows": true }),
        ),
    )
    .await;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_body = body_text(detail_resp).await;
    let detail_json: Value = serde_json::from_str(&detail_body).unwrap();
    assert_eq!(detail_json["attestation_status"], json!("failed"), "{detail_body}");
    assert_eq!(detail_json["mismatch_code"], json!("tampered_receipt"), "{detail_body}");
    assert!(
        !detail_body.contains("result_salt"),
        "computation_get must never leak result_salt: {detail_body}"
    );
}

#[tokio::test]
async fn api_action_approval_pass_enforces_human_csrf_unknown_fields_and_revokes() {
    let mut cfg = common::config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = true;
    cfg.profiles.insert("builder-ui".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg.agent_tokens =
        Some(SecretString::from(format!("builder-ui:{BUILDER_TOKEN},operator:{OPERATOR_TOKEN}")));
    let hub = common::TestHub::new(cfg);

    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    let aid_for_db = agent_id.clone();
    hub.state
        .hub
        .db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = 'default'",
                [],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES ('default', 'builder-ui', ?1, ?2, ?2)",
                [&aid_for_db, &now],
            )?;
            tx.execute(
                "INSERT INTO session_credentials \
                 (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, \
                  tools_json, issued_by, issued_at, idle_expires_at, expires_at, kind) \
                 VALUES ('default', 'cred-ui-1', 'hash-ui-1', 'builder-ui', 'node-ui', 'item-ui', 1, \
                         '[\"task_add\"]', 'operator', ?1, '2099-01-01T00:00:00+00:00', \
                         '2099-01-01T00:00:00+00:00', 'node')",
                [&now],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let dev = Caller {
        label: "builder-ui".into(),
        kind: ua_core::ActorKind::Agent,
        profile: ua_core::Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id),
        oauth: None,
    };
    let op = Caller {
        label: "operator".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Ui,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    // 1. Park with verified session anchor and approve as `session`-scoped reusable pass.
    let err = ua_tools::approvals::with_verified_session_anchor(
        Some("cred:cred-ui-1".into()),
        hub.state.registry.call(&hub.state.hub, &dev, "task_add", json!({ "title": "API reusable" })),
    )
    .await
    .unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = err else { panic!("{err:?}") };

    let resolved = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": approval_id, "decision": "approve", "pass_scope": "session", "pass_max_uses": 5 }),
        )
        .await
        .unwrap();
    let pass_id = resolved["reusable_pass"]["id"].as_i64().unwrap();

    // 2. GET /api/approvals lists the active reusable pass.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let list_before =
        common::json_body(hub.send(common::get("/api/approvals", Some(&cookie), None)).await).await;
    assert!(
        list_before["reusable_passes"].as_array().unwrap().iter().any(|p| p["id"] == pass_id),
        "{list_before}"
    );

    // 3. Unauthenticated caller -> 401; non-human agent bearer -> 403.
    let unauth =
        hub.send(common::post_json("/api/action/approval-pass", &json!({ "id": pass_id }), &[])).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let agent_auth = format!("Bearer {BUILDER_TOKEN}");
    let agent_resp = hub
        .send(common::post_json(
            "/api/action/approval-pass",
            &json!({ "id": pass_id }),
            &[("authorization", &agent_auth)],
        ))
        .await;
    assert_eq!(agent_resp.status(), StatusCode::FORBIDDEN);

    // 4. Cookie session without CSRF or with wrong CSRF -> 403.
    let no_csrf = hub
        .send(common::post_json(
            "/api/action/approval-pass",
            &json!({ "id": pass_id }),
            &[("cookie", &cookie)],
        ))
        .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let wrong_csrf = hub
        .send(common::post_json(
            "/api/action/approval-pass",
            &json!({ "id": pass_id }),
            &[("cookie", &cookie), ("x-csrf-token", "wrong-token")],
        ))
        .await;
    assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Unknown fields are refused with 400 (deny_unknown_fields).
    let unknown = hub
        .send(common::post_json(
            "/api/action/approval-pass",
            &json!({ "id": pass_id, "unexpected": true }),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    // 6. Verified human session + valid CSRF header revokes the reusable pass.
    let ok_rev = hub
        .send(common::post_json(
            "/api/action/approval-pass",
            &json!({ "id": pass_id, "reason": "no longer needed" }),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(ok_rev.status(), StatusCode::OK);
    let rev_json = common::json_body(ok_rev).await;
    assert_eq!(rev_json["ok"], json!(true));
    assert_eq!(rev_json["reusable_pass"]["status"], json!("revoked"));

    // 7. After revoke, GET /api/approvals no longer lists the pass as active.
    let list_after =
        common::json_body(hub.send(common::get("/api/approvals", Some(&cookie), None)).await).await;
    assert!(
        !list_after["reusable_passes"].as_array().unwrap().iter().any(|p| p["id"] == pass_id),
        "{list_after}"
    );

    // 8. POST /api/action/approval also supports revoking a live one-shot pass.
    let one_shot = park(&hub.state, "One-shot to revoke").await;
    let approve_resp = hub
        .send(common::post_json(
            "/api/action/approval",
            &json!({ "id": one_shot, "decision": "approve" }),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let revoke_resp = hub
        .send(common::post_json(
            "/api/action/approval",
            &json!({ "id": one_shot, "decision": "revoke", "reason": "changed mind" }),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    assert_eq!(approval_status(&hub.state, one_shot), "revoked");
}

#[tokio::test]
async fn profile_definition_approval_page_renders_readable_diff_with_config_profile_and_children() {
    let mut cfg = config();
    cfg.profile_definitions.insert(
        "cfg-base".into(),
        ua_core::profiles::ProfileDef {
            mode: Some(ua_core::profiles::ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "profile_status".into()],
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "cfg-child".into(),
        ua_core::profiles::ProfileDef {
            extends: Some("cfg-base".into()),
            allow_tools: vec!["memory_search".into()],
            ..Default::default()
        },
    );
    let (router, state) = app(cfg);
    let op_uid: String = state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT user_id FROM org_memberships WHERE org_id = ?1 AND name = 'operator' LIMIT 1",
                rusqlite::params![ua_core::DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let op = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(op_uid),
        oauth: None,
    };

    let err = call(
        &state,
        &op,
        "profile_definition_put",
        json!({
            "name": "cfg-base",
            "definition": {
                "mode": "allow_list",
                "allow_tools": ["task_list", "profile_status", "task_claim"]
            }
        }),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else {
        panic!("expected ApprovalRequired, got {err:?}");
    };

    // `GET /api/approvals/{id}` uses `approvals::get_with_cfg` and returns the readable diff
    // with exact `+2 −0` counts (target + affected child), not raw JSON.
    let detail_resp =
        send(&router, get(&format!("/api/approvals/{approval_id}"), Some(OPERATOR_TOKEN))).await;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_json = body_json(detail_resp).await;
    let diff = detail_json["display"]["diff"].as_str().unwrap_or_else(|| panic!("{detail_json}"));
    assert_eq!(detail_json["display"]["lines_added"], 2);
    assert_eq!(detail_json["display"]["lines_removed"], 0);
    assert!(diff.contains("+ tool: task_claim"), "{diff}");
    assert!(diff.contains("--- affected child profile: cfg-child"), "{diff}");
    assert!(!diff.contains("+ tool: task_list"), "{diff}");

    // `GET /api/approvals` also includes the same readable diff on pending rows.
    let list_resp = send(&router, get("/api/approvals", Some(OPERATOR_TOKEN))).await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
    let row = list_json["pending"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"].as_i64() == Some(approval_id))
        .expect("pending row present");
    let list_diff = row["display"]["diff"].as_str().unwrap_or_else(|| panic!("{row}"));
    assert_eq!(row["display"]["lines_added"], 2);
    assert_eq!(row["display"]["lines_removed"], 0);
    assert!(list_diff.contains("+ tool: task_claim"), "{list_diff}");
    assert!(list_diff.contains("--- affected child profile: cfg-child"), "{list_diff}");
}

/// `#3260`: on `/ui/tasks/{id}` in a non-default organization, dependency
/// `created_by` renders the creator's human-readable name (including after an
/// agent rename and for a person member) instead of the raw immutable
/// `PrincipalId`, falling back to the raw id when no `principal_names` row
/// exists.
#[tokio::test]
async fn non_default_org_task_detail_displays_resolved_dependency_creator_names() {
    let mut cfg = common::config();
    cfg.profiles.insert("operator".into(), "operator".into());
    let hub = common::TestHub::new(cfg);
    let cookie = hub.sign_in("operator").await;

    let owner_uid: String = hub
        .state
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT user_id FROM org_bootstrap", [], |r| r.get(0))?))
        .unwrap();
    let agent_id = ua_store::principals::mint_agent_id().to_string();
    let orphan_id = ua_store::principals::mint_agent_id().to_string();
    let owner_uid_seed = owner_uid.clone();
    let agent_id_seed = agent_id.clone();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', '[\"developer\",\"operator\"]', ?1)",
                [&now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('org-b', ?1, 'orgb-owner', 'org_owner', 'system', ?2)",
                rusqlite::params![owner_uid_seed, now],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('org-b', 'orgb-builder', ?1, ?1, ?2)",
                rusqlite::params![now, agent_id_seed],
            )?;
            Ok(())
        })
        .unwrap();

    let orgb_agent = Caller {
        label: "orgb-builder".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("orgb-s".into()),
        transport: Transport::Mcp,
        org_id: "org-b".into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id.clone()),
        oauth: None,
    };
    let orgb_owner = Caller {
        label: "orgb-owner".into(),
        kind: ActorKind::Person,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: "org-b".into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(owner_uid.clone()),
        oauth: None,
    };

    let prereq = call(&hub.state, &orgb_agent, "task_add", json!({ "title": "OrgB prereq" })).await.unwrap()
        ["id"]
        .as_i64()
        .unwrap();
    let middle = call(&hub.state, &orgb_agent, "task_add", json!({ "title": "OrgB middle" })).await.unwrap()
        ["id"]
        .as_i64()
        .unwrap();
    let downstream =
        call(&hub.state, &orgb_agent, "task_add", json!({ "title": "OrgB downstream" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    let orphan_dep =
        call(&hub.state, &orgb_agent, "task_add", json!({ "title": "OrgB orphan dep" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();

    call(
        &hub.state,
        &orgb_agent,
        "dependency_add",
        json!({ "task_id": middle, "depends_on_task_id": prereq }),
    )
    .await
    .unwrap();
    call(
        &hub.state,
        &orgb_owner,
        "dependency_add",
        json!({ "task_id": downstream, "depends_on_task_id": middle }),
    )
    .await
    .unwrap();

    // Rename orgb-builder -> orgb-builder-renamed and attach one edge with an
    // unmapped principal id to confirm raw-id fallback on the task detail page.
    let agent_id_rename = agent_id.clone();
    let orphan_id_write = orphan_id.clone();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            ua_store::principal_ids::rename_agent(tx, "org-b", &agent_id_rename, "orgb-builder-renamed")?;
            let mid_node: String = tx.query_row(
                "SELECT id FROM graph_nodes WHERE org_id = 'org-b' AND kind = 'task' AND external_id = ?1",
                [middle.to_string()],
                |r| r.get(0),
            )?;
            let now = ua_core::time::now();
            let orphan_node = format!("gn-ui-orphan-{orphan_dep}");
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, asserted_by, \
                 asserted_by_kind, source_kind, source_ref, created_at, updated_at) \
                 VALUES (?1, 'org-b', 'task', ?2, 'org', 'system', 'system', 'event', 'test', ?3, ?3)",
                rusqlite::params![orphan_node, orphan_dep.to_string(), now],
            )?;
            tx.execute(
                "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, \
                 weight, asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, \
                 valid_from, meta_json) \
                 VALUES ('ge-ui-orphan', 'org-b', ?1, ?2, 'depends_on', '', 'active', 1.0, ?3, 'agent', ?4, \
                         'event', 'test', ?4, '{\"dependency_id\":998}')",
                rusqlite::params![mid_node, orphan_node, orphan_id_write, now],
            )?;
            Ok(())
        })
        .unwrap();

    let csrf = hub.csrf(&cookie).await;
    let sw =
        hub.send(common::form("/login/switch", &[("org", "org-b"), ("csrf", &csrf)], Some(&cookie))).await;
    assert_eq!(sw.status(), StatusCode::OK);
    let orgb_cookie = common::session_cookie(&sw).unwrap();

    let orgb_csrf = hub.csrf(&orgb_cookie).await;
    let dep_mid = hub
        .send(common::post_json(
            "/api/tools/dependency_list",
            &json!({ "task_id": middle }),
            &[("cookie", orgb_cookie.as_str()), ("x-csrf-token", orgb_csrf.as_str())],
        ))
        .await;
    assert_eq!(dep_mid.status(), StatusCode::OK);
    let mid_text = common::text_body(dep_mid).await;
    assert!(mid_text.contains("orgb-builder-renamed"), "expected renamed agent display: {mid_text}");
    assert!(mid_text.contains(&orphan_id), "expected raw-id fallback: {mid_text}");
    assert!(!mid_text.contains(&agent_id), "raw agent id must not appear when resolved: {mid_text}");

    // `downstream` waits on `middle` (added by person member `orgb-owner`).
    let dep_down = hub
        .send(common::post_json(
            "/api/tools/dependency_list",
            &json!({ "task_id": downstream }),
            &[("cookie", orgb_cookie.as_str()), ("x-csrf-token", orgb_csrf.as_str())],
        ))
        .await;
    assert_eq!(dep_down.status(), StatusCode::OK);
    let down_text = common::text_body(dep_down).await;
    assert!(down_text.contains("orgb-owner"), "expected member display: {down_text}");
    assert!(!down_text.contains(&owner_uid), "raw user id must not appear when resolved: {down_text}");
}
