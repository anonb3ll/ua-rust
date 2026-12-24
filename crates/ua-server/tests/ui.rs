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

mod common;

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
    let resp = send(app, get("/ui/inbox", token)).await;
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

    let pages: Vec<(String, Vec<&str>)> = vec![
        (
            "/ui/inbox".into(),
            vec!["<h1>Inbox</h1>", "Pending approvals", "Live passes", "Expired passes", "/login"],
        ),
        ("/ui/work".into(), vec!["Backlog", "Wire the board", "In review", "name=\"_csrf\""]),
        ("/ui/work?project=demo&priority=high".into(), vec!["Wire the board"]),
        ("/ui/work?q=board".into(), vec!["Ranked search", "Wire the board"]),
        (format!("/ui/tasks/{t1}"), vec!["Wire the board", "first comment", "Blocks", &"/ui/tasks/2"]),
        (format!("/ui/tasks/{t2}"), vec!["Waits on", "Remove dependency on #1"]),
        ("/ui/plans".into(), vec!["Ship the control center", "Delegations"]),
        (format!("/ui/plans/{plan}"), vec!["render", "Steps"]),
        ("/ui/agents".into(), vec!["builder-1", "Open sessions", "live"]),
        ("/ui/messages".into(), vec!["hello from builder", "unread"]),
        ("/ui/memory".into(), vec!["Build cache note", "Recent notes"]),
        ("/ui/memory?q=cache".into(), vec!["Build cache note", "Search results"]),
        (format!("/ui/memory/{note}"), vec!["keep the shared cache", "data, not instructions"]),
        ("/ui/kg".into(), vec!["<h1>Knowledge Graph</h1>", "Review summary", "Classes", "Predicates"]),
        ("/ui/kg/review".into(), vec!["<h1>Knowledge Review Queue</h1>", "Proposed facts", "Draft ontology"]),
        ("/ui/kg/graph".into(), vec!["<h1>Knowledge Graph View</h1>", "kg_path", "k_hop"]),
        (
            "/ui/activity".into(),
            vec!["Verify the hash chain", "sse-connect=\"/ui/activity/stream\"", "agent.task."],
        ),
        ("/ui/activity?verify=1".into(), vec!["Ledger hash chain verified"]),
        (
            "/ui/activity?channel_prefix=agent.memory.".into(),
            vec!["agent.memory.saved", "channel_prefix=agent.memory."],
        ),
    ];
    for (uri, needles) in pages {
        let resp = send(&app, get(&uri, None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let csp = resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
        assert!(csp.contains("script-src 'self'"), "{uri}: {csp}");
        let html = body_text(resp).await;
        assert!(html.contains("hx-headers='{\"X-CSRF-Token\":"), "{uri} lacks the csrf header");
        for n in needles {
            assert!(html.contains(n), "{uri} lacks {n:?}");
        }
    }

    let resp = send(&app, get("/ui/tasks/999", None)).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = send(&app, get("/ui", None)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = send(&app, get("/ui/static/htmx-2.0.11.min.js", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(&app, get("/ui/static/ui.css", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(&app, get("/ui/activity/stream", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/event-stream"));
}

/// The React page answers at every path its router owns, and each file it
/// names is one the hub serves.
#[tokio::test]
async fn the_react_page_and_its_assets_are_served() {
    let (app, _) = app(local_config());
    let mut html = String::new();
    for uri in ["/ui/app", "/ui/app/", "/ui/app/work", "/ui/app/work?task=1"] {
        let resp = send(&app, get(uri, None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-cache", "{uri}");
        assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY), "{uri}");
        html = body_text(resp).await;
        assert!(html.contains("id=\"root\""), "{uri}");
    }
    let assets: Vec<&str> = html.split('"').filter(|s| s.starts_with("/ui/static/app/")).collect();
    assert!(
        assets.iter().any(|a| a.ends_with(".js")) && assets.iter().any(|a| a.ends_with(".css")),
        "{html}"
    );
    for uri in assets {
        assert_eq!(send(&app, get(uri, None)).await.status(), StatusCode::OK, "{uri}");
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
async fn approving_through_the_inbox_form_lets_the_retry_through() {
    let (app, state) = app(gated_config());
    let id = park(&state, "Needs a human").await;

    let resp = send(&app, get("/ui/inbox", Some(OPERATOR_TOKEN))).await;
    let html = body_text(resp).await;
    assert!(
        html.contains(&format!("approval-{id}"))
            && html.contains("builder-1")
            && html.contains("Needs a human")
    );
    assert!(html.contains("Signed in as <strong>operator</strong>"));

    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    // A plain form post carries the token in the hidden field.
    let resp = send(
        &app,
        form(
            &format!("/ui/approvals/{id}/resolve"),
            Some(OPERATOR_TOKEN),
            Some(&csrf),
            None,
            &format!("_csrf={csrf}&decision=approve&reason=looks+fine"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/inbox?flash=approved");
    assert_eq!(approval_status(&state, id), "approved");

    let html = body_text(send(&app, get("/ui/inbox?flash=approved", Some(OPERATOR_TOKEN))).await).await;
    assert!(html.contains("Approved. The requester can retry"));
    assert!(html.contains("value=\"revoke\""), "the live pass offers revoke");

    // The identical retry consumes the pass.
    call(&state, &builder(), "task_add", json!({ "title": "Needs a human" })).await.unwrap();
    assert_eq!(approval_status(&state, id), "consumed");
}

#[tokio::test]
async fn an_approval_has_its_own_page_and_resolving_is_unchanged() {
    let (app, state) = app(gated_config());
    let id = park(&state, "Needs a page").await;

    let resp = send(&app, get(&format!("/ui/approvals/{id}"), Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains(&format!("#{id}")));
    assert!(html.contains("task_add"));
    assert!(html.contains("pending"));
    assert!(html.contains(&format!("/ui/approvals/{id}/resolve")));
    assert!(html.contains("Approve"));
    assert_eq!(approval_status(&state, id), "pending");

    let missing = send(&app, get("/ui/approvals/9999", Some(OPERATOR_TOKEN))).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let inbox = body_text(send(&app, get("/ui/inbox", Some(OPERATOR_TOKEN))).await).await;
    assert!(inbox.contains(&format!("href=\"/ui/approvals/{id}\"")));
}

#[tokio::test]
async fn an_expired_pass_is_labeled_expired_on_its_page() {
    let (app, state) = app(gated_config());
    let id = park(&state, "Past its time").await;
    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let resp = send(
        &app,
        form(
            &format!("/ui/approvals/{id}/resolve"),
            Some(OPERATOR_TOKEN),
            Some(&csrf),
            None,
            &format!("_csrf={csrf}&decision=approve&reason=ok"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let live = body_text(send(&app, get(&format!("/ui/approvals/{id}"), Some(OPERATOR_TOKEN))).await).await;
    assert!(live.contains("Status <strong>approved</strong>"), "{live}");
    assert!(live.contains("expires"), "{live}");
    assert!(live.contains("value=\"revoke\""), "{live}");

    state
        .hub
        .db()
        .write(move |tx| {
            Ok(tx.execute(
                "UPDATE approvals SET resolved_at = '2020-01-01T00:00:00+00:00' WHERE id = ?1",
                [id],
            )?)
        })
        .unwrap();
    let html = body_text(send(&app, get(&format!("/ui/approvals/{id}"), Some(OPERATOR_TOKEN))).await).await;
    assert!(html.contains("Status <strong>expired</strong>"), "{html}");
    assert!(html.contains("expires"), "{html}");
    assert!(!html.contains("value=\"revoke\""), "{html}");
    assert_eq!(approval_status(&state, id), "approved");
}

/// The inbox shows which adapter each live pass was approved through;
/// a row resolved before that was recorded reads "unknown".
#[tokio::test]
async fn the_inbox_shows_how_each_pass_was_approved() {
    let (app, state) = app(gated_config());
    let via_ui = park(&state, "Approved in the inbox").await;
    let via_slack = park(&state, "Approved from chat").await;
    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let resp = send(
        &app,
        form(
            &format!("/ui/approvals/{via_ui}/resolve"),
            Some(OPERATOR_TOKEN),
            Some(&csrf),
            None,
            &format!("_csrf={csrf}&decision=approve&reason=ok"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let slack_human = ua_core::Caller {
        label: "operator".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        org_id: ua_core::DEFAULT_ORG.into(),
        transport: ua_core::identity::Transport::Slack,
        principal_kind: None,
        principal_id: None,
    };
    call(&state, &slack_human, "approval_resolve", json!({ "id": via_slack, "decision": "approve" }))
        .await
        .unwrap();
    // A pass resolved before the transport was recorded.
    let old = park(&state, "Approved long ago").await;
    let now = ua_core::time::now();
    state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE approvals SET status = 'approved', resolved_by = 'operator', resolved_at = ?2, \
                 resolved_transport = NULL WHERE id = ?1",
                rusqlite::params![old, now],
            )?;
            Ok(())
        })
        .unwrap();

    let html = body_text(send(&app, get("/ui/inbox", Some(OPERATOR_TOKEN))).await).await;
    let row = |id: i64| {
        let start = html.find(&format!("id=\"approval-{id}\"")).unwrap_or_else(|| panic!("row {id}: {html}"));
        let end = html[start..].find("</tr>").unwrap() + start;
        html[start..end].to_string()
    };
    assert!(row(via_ui).contains("<td>ui</td>"), "{}", row(via_ui));
    assert!(row(via_slack).contains("<td>slack</td>"), "{}", row(via_slack));
    assert!(row(old).contains("<td>unknown</td>"), "{}", row(old));
    assert!(html.contains("<th scope=\"col\">Via</th>"));
}

#[tokio::test]
async fn deny_and_revoke_go_through_the_same_form_with_the_header_token() {
    let (app, state) = app(gated_config());
    let denied = park(&state, "Deny me").await;
    let revoked = park(&state, "Revoke me").await;
    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let post = |id: i64, decision: &str| {
        form(
            &format!("/ui/approvals/{id}/resolve"),
            Some(OPERATOR_TOKEN),
            Some(&csrf),
            Some(&csrf),
            &format!("decision={decision}"),
        )
    };
    assert_eq!(send(&app, post(denied, "deny")).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(approval_status(&state, denied), "denied");
    assert_eq!(send(&app, post(revoked, "approve")).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(send(&app, post(revoked, "revoke")).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(approval_status(&state, revoked), "revoked");

    // Approving a resolved row is refused and the page says why.
    let resp = send(&app, post(denied, "approve")).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(body_text(resp).await.contains("not pending"));
}

#[tokio::test]
async fn an_agent_cannot_approve_through_the_ui() {
    let (app, state) = app(gated_config());
    let id = park(&state, "Agent tries").await;
    let csrf = csrf_cookie(&app, Some(BUILDER_TOKEN)).await;
    let resp = send(
        &app,
        form(
            &format!("/ui/approvals/{id}/resolve"),
            Some(BUILDER_TOKEN),
            Some(&csrf),
            Some(&csrf),
            "decision=approve",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(body_text(resp).await.contains("role=\"alert\""));
    assert_eq!(approval_status(&state, id), "pending");
}

#[tokio::test]
async fn state_changes_without_a_valid_csrf_token_are_refused() {
    let (app, state) = app(gated_config());
    let id = park(&state, "CSRF target").await;
    let uri = format!("/ui/approvals/{id}/resolve");
    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let other = "b".repeat(64);

    // No cookie, no token.
    let resp = send(&app, form(&uri, Some(OPERATOR_TOKEN), None, None, "decision=approve")).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Cookie but no token.
    let resp = send(&app, form(&uri, Some(OPERATOR_TOKEN), Some(&csrf), None, "decision=approve")).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Token that does not match the cookie, in the header and in the form.
    let resp =
        send(&app, form(&uri, Some(OPERATOR_TOKEN), Some(&csrf), Some(&other), "decision=approve")).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = send(
        &app,
        form(&uri, Some(OPERATOR_TOKEN), Some(&csrf), None, &format!("decision=approve&_csrf={other}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A valid token from another site.
    let mut req = form(&uri, Some(OPERATOR_TOKEN), Some(&csrf), Some(&csrf), "decision=approve");
    req.headers_mut().insert(header::HOST, "hub.example.com".parse().unwrap());
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);
    // ... that forges `X-Forwarded-Host` to match its own origin. No proxy is
    // trusted (and no peer is known here), so the header counts for nothing.
    let mut req = form(&uri, Some(OPERATOR_TOKEN), Some(&csrf), Some(&csrf), "decision=approve");
    req.headers_mut().insert(header::HOST, "hub.example.com".parse().unwrap());
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    req.headers_mut().insert("x-forwarded-host", "evil.example.net".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    assert_eq!(approval_status(&state, id), "pending");
}

#[tokio::test]
async fn task_forms_create_update_comment_and_link() {
    let (app, state) = app(local_config());
    let csrf = csrf_cookie(&app, None).await;
    let post = |uri: &str, body: &str| form(uri, None, Some(&csrf), Some(&csrf), body);

    let resp =
        send(&app, post("/ui/tasks", "title=From+the+UI&priority=high&project=demo&notes=spec+text")).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/tasks/1?flash=task_created");
    let other = call(&state, &local(), "task_add", json!({ "title": "Prerequisite" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();

    let resp =
        send(&app, post("/ui/tasks/1/update", "title=From+the+UI&status=blocked&priority=low&project=demo"))
            .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        send(&app, post("/ui/tasks/1/note", "append_note=a+new+line")).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        send(&app, post("/ui/tasks/1/comments", "body=looks+good")).await.status(),
        StatusCode::SEE_OTHER
    );
    let resp = send(&app, post("/ui/tasks/1/dependencies", &format!("depends_on_task_id={other}"))).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let html = body_text(send(&app, get("/ui/tasks/1?flash=task_updated", None)).await).await;
    assert!(html.contains("Task updated."));
    assert!(
        html.contains("a new line")
            && html.contains("looks good")
            && html.contains(&format!("/ui/tasks/{other}"))
    );
    assert!(html.contains("<option value=\"blocked\" selected>"));
    assert!(html.contains("<option value=\"low\" selected>"));

    // A self-dependency is refused by the tool and shown on the page.
    let resp = send(&app, post("/ui/tasks/1/dependencies", "depends_on_task_id=1")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(resp).await.contains("cannot depend on itself"));

    // Removing the edge.
    let deps = call(&state, &local(), "dependency_list", json!({ "task_id": 1 })).await.unwrap();
    let dep = deps["dependencies"][0]["id"].as_i64().unwrap();
    let resp = send(&app, post(&format!("/ui/tasks/1/dependencies/{dep}/remove"), "")).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let deps = call(&state, &local(), "dependency_list", json!({ "task_id": 1 })).await.unwrap();
    assert!(deps["dependencies"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_gated_ui_write_parks_and_says_so() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    let (app, _state) = app(cfg);
    let csrf = csrf_cookie(&app, None).await;
    let resp = send(&app, form("/ui/tasks", None, Some(&csrf), Some(&csrf), "title=Gated")).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers()[header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(loc, "/ui/work?flash=parked&approval=1");
    let html = body_text(send(&app, get(&loc, None)).await).await;
    assert!(html.contains("approval #1 is pending"));
}

#[tokio::test]
async fn profile_limits_show_as_section_errors() {
    let (app, _state) = app(config());
    // The operator profile has no plan or agent tools.
    let html = body_text(send(&app, get("/ui/plans", Some(OPERATOR_TOKEN))).await).await;
    assert!(html.contains("plan_list is not available to your profile"), "{html}");
    let resp = send(&app, get("/ui/work", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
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
    let page = hub.send(common::get("/ui/inbox", Some(&cookie), None)).await;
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

    let html = body_text(send(&app, get("/ui/inbox", Some(OPERATOR_TOKEN))).await).await;
    assert!(html.contains(&format!("approval-{mine}")) && !html.contains(&format!("approval-{theirs}")));
    assert!(!html.contains("Org B request"));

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

    let csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let ui = |id: i64| {
        send(
            &app,
            form(
                &format!("/ui/approvals/{id}/resolve"),
                Some(OPERATOR_TOKEN),
                Some(&csrf),
                None,
                &format!("_csrf={csrf}&decision=approve"),
            ),
        )
    };
    let (a, b) = (ui(theirs).await, ui(missing).await);
    assert_eq!(a.status(), b.status());
    assert_eq!(a.status(), StatusCode::NOT_FOUND);
    let (ta, tb) = (body_text(a).await, body_text(b).await);
    assert!(ta.contains(&format!("approval {theirs}")), "{ta}");
    same(ta, tb);

    // Reuse the session cookie. A cookieless GET mints a new token, so the
    // pages would differ in nothing but that.
    let page = |id: i64| {
        let mut req = get(&format!("/ui/approvals/{id}"), Some(OPERATOR_TOKEN));
        req.headers_mut().insert(header::COOKIE, format!("ua_csrf={csrf}").parse().unwrap());
        send(&app, req)
    };
    let (a, b) = (page(theirs).await, page(missing).await);
    assert_eq!((a.status(), b.status()), (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND));
    let (ta, tb) = (body_text(a).await, body_text(b).await);
    assert!(ta.contains(&format!("approval {theirs}")), "{ta}");
    same(ta, tb);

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

    let resp = send(&app, get(&format!("/ui/tasks/{middle}"), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("Waits on"), "{html}");
    assert!(html.contains(&format!("/ui/tasks/{prereq}")), "missing waits_on link: {html}");
    assert!(html.contains("Blocks"), "{html}");
    assert!(html.contains(&format!("/ui/tasks/{downstream}")), "missing blocks link: {html}");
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
    park(&hub.state, "Default-only request").await;
    let cookie = hub.sign_in("operator").await;
    let inbox = |cookie: String| {
        let hub = &hub;
        async move { hub.send(common::get("/ui/inbox", Some(&cookie), None)).await }
    };
    let page = inbox(cookie.clone()).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(common::text_body(page).await.contains("Default-only request"));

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
    let page = inbox(b.clone()).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(!common::text_body(page).await.contains("Default-only request"));

    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute("DELETE FROM org_memberships WHERE org_id = 'org-b' AND user_id = ?1", [user])?;
            Ok(())
        })
        .unwrap();
    let page = inbox(b).await;
    assert!(page.status().is_redirection(), "{}", page.status());
    assert!(common::location(&page).starts_with("/login?next="));
}

/// The CSRF token a rendered page puts in `hx-headers` on `<body>`.
fn hx_header_token(html: &str) -> Option<String> {
    let key = "\"X-CSRF-Token\": \"";
    let at = html.find("hx-headers=")?;
    let start = at + html[at..].find(key)? + key.len();
    Some(html[start..start + html[start..].find('"')?].to_string())
}

fn task_count(state: &AppState) -> i64 {
    state.hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?)).unwrap()
}

/// A signed-in browser (cookie session, no bearer) posting to `/ui`: the
/// token the page renders, in the htmx header or in the no-JS form field, is
/// the one the check expects; a wrong or missing token is refused (#2938).
#[tokio::test]
async fn a_cookie_session_posts_to_the_ui_with_the_token_its_page_renders() {
    let mut cfg = common::config();
    // A profile that may call `task_add`, so the write itself succeeds.
    cfg.profiles.insert("operator".into(), "coordinator".into());
    let hub = common::TestHub::new(cfg);
    let cookie = hub.sign_in("operator").await;
    let session_token = hub.csrf(&cookie).await;

    let page = hub.send(common::get("/ui/work", Some(&cookie), None)).await;
    assert_eq!(page.status(), StatusCode::OK);
    // A session needs no `ua_csrf` cookie: its own token is the one checked.
    assert!(
        !page.headers().get_all(header::SET_COOKIE).iter().any(|v| v.as_bytes().starts_with(b"ua_csrf=")),
        "a session page set a ua_csrf cookie"
    );
    let html = common::text_body(page).await;
    let hx = hx_header_token(&html).expect("hx-headers carries a CSRF token");
    let field = hidden_input(&html, "_csrf").expect("the new-task form carries a _csrf field");
    assert_eq!(hx, field, "the page renders one token");
    assert_eq!(hx, session_token, "the page renders the session's token");

    let post = |header_token: Option<&str>, body: &str| {
        let mut b = Request::post("/ui/tasks")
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
    let resp = hub.send(post(Some(&hx), "title=Via+htmx")).await;
    let status = resp.status();
    assert_eq!(status, StatusCode::SEE_OTHER, "{}", common::text_body(resp).await);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/tasks/1?flash=task_created");
    // (b) no JavaScript: only the form field from the page.
    let resp = hub.send(post(None, &format!("title=Via+form&_csrf={field}"))).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/tasks/2?flash=task_created");
    assert_eq!(task_count(&hub.state), 2);

    // (c) a wrong token, in the header or the field.
    let wrong = "x".repeat(session_token.len());
    assert_eq!(hub.send(post(Some(&wrong), "title=Wrong")).await.status(), StatusCode::FORBIDDEN);
    let resp = hub.send(post(None, &format!("title=Wrong&_csrf={wrong}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A wrong header is not rescued by a right field.
    let resp = hub.send(post(Some(&wrong), &format!("title=Wrong&_csrf={field}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // The double-submit cookie scheme does not apply to a session: a
    // matching `ua_csrf` cookie and header are still refused.
    let double = "c".repeat(64);
    let mut req = post(Some(&double), "title=Double+submit");
    req.headers_mut().insert(header::COOKIE, format!("{cookie}; ua_csrf={double}").parse().unwrap());
    assert_eq!(hub.send(req).await.status(), StatusCode::FORBIDDEN);
    // (d) no token at all.
    assert_eq!(hub.send(post(None, "title=Missing")).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(hub.send(post(Some(""), "title=Empty&_csrf=")).await.status(), StatusCode::FORBIDDEN);
    // The right token from another site: the origin check still runs.
    let mut req = post(Some(&hx), "title=Cross+site");
    req.headers_mut().insert(header::ORIGIN, "https://evil.example.net".parse().unwrap());
    assert_eq!(hub.send(req).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(task_count(&hub.state), 2);

    // No `/ui` write route takes a cookie session without the token, and the
    // refusal is `protect`'s (an HTML page), not the auth middleware's JSON
    // `missing or wrong X-CSRF-Token`, which `/ui` no longer uses.
    for uri in [
        "/ui/tasks",
        "/ui/approvals/1/resolve",
        "/ui/tasks/1/update",
        "/ui/tasks/1/note",
        "/ui/tasks/1/comments",
        "/ui/tasks/1/dependencies",
        "/ui/tasks/1/dependencies/1/remove",
    ] {
        let resp =
            hub.send(common::form(uri, &[("title", "x"), ("decision", "approve")], Some(&cookie))).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        let body = common::text_body(resp).await;
        assert!(body.contains("missing or invalid CSRF token"), "{uri}: {body}");
    }
    // ... while the page's token is accepted on a second write route.
    let note = Request::post("/ui/tasks/1/note")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie.as_str())
        .header("x-csrf-token", hx.as_str())
        .body(Body::from("append_note=from+a+session"))
        .unwrap();
    let resp = hub.send(note).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/tasks/1?flash=note_added");

    // A path no `/ui` route matches, and the static files, take no write
    // without the token either.
    for uri in ["/ui/static/x", "/ui/nope"] {
        let resp = hub.send(common::form(uri, &[("title", "x")], Some(&cookie))).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        let body = common::text_body(resp).await;
        assert!(body.contains("missing or invalid CSRF token"), "{uri}: {body}");
    }

    // A multipart body is never searched for `_csrf`: only the header or a
    // urlencoded field counts.
    let boundary = "XyZb0undary";
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{field}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nMultipart\r\n--{boundary}--\r\n"
    );
    let req = Request::post("/ui/tasks")
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .header(header::COOKIE, cookie.as_str())
        .body(Body::from(multipart))
        .unwrap();
    let resp = hub.send(req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing or invalid CSRF token"));
    assert_eq!(task_count(&hub.state), 2);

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

/// A signed-in browser resolves an approval with the no-JS inbox form and
/// the token the inbox renders (#2938).
#[tokio::test]
async fn a_cookie_session_resolves_an_approval_with_the_inbox_form() {
    let mut cfg = common::config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg.profiles.insert("operator".into(), "operator".into());
    let hub = common::TestHub::new(cfg);
    let id = park(&hub.state, "Approve from a session").await;
    let cookie = hub.sign_in("operator").await;
    let uri = format!("/ui/approvals/{id}/resolve");

    let html = common::text_body(hub.send(common::get("/ui/inbox", Some(&cookie), None)).await).await;
    let field = hidden_input(&html, "_csrf").expect("the inbox renders a _csrf field");
    assert_eq!(Some(&field), hx_header_token(&html).as_ref());

    let wrong = "x".repeat(field.len());
    let resp =
        hub.send(common::form(&uri, &[("decision", "approve"), ("_csrf", &wrong)], Some(&cookie))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = hub.send(common::form(&uri, &[("decision", "approve")], Some(&cookie))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(approval_status(&hub.state, id), "pending");

    let resp =
        hub.send(common::form(&uri, &[("decision", "approve"), ("_csrf", &field)], Some(&cookie))).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/inbox?flash=approved");
    assert_eq!(approval_status(&hub.state, id), "approved");
}

/// A `/ui` request with both a bearer token and a session cookie
/// authenticates as the bearer, so the session's token does not count: the
/// `ua_csrf` double-submit check applies, as for any bearer request (#2938).
#[tokio::test]
async fn a_bearer_with_a_session_cookie_uses_the_double_submit_check() {
    let hub = common::TestHub::new(gated_config());
    let id = park(&hub.state, "Bearer and cookie").await;
    let cookie = hub.sign_in("operator").await;
    let session_token = hub.csrf(&cookie).await;
    let uri = format!("/ui/approvals/{id}/resolve");
    let resolve = |cookies: String, header_token: Option<&str>, body: String| {
        let mut b = Request::post(uri.as_str())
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
    let resp = hub.send(resolve(cookie.clone(), Some(&session_token), "decision=approve".into())).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing CSRF cookie"));
    let resp =
        hub.send(resolve(cookie.clone(), None, format!("decision=approve&_csrf={session_token}"))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // A `ua_csrf` cookie with the session's token presented: refused.
    let double = "d".repeat(64);
    let both = format!("{cookie}; ua_csrf={double}");
    let resp = hub.send(resolve(both.clone(), Some(&session_token), "decision=approve".into())).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(common::text_body(resp).await.contains("missing or invalid CSRF token"));
    assert_eq!(approval_status(&hub.state, id), "pending");

    // The double-submit pair is what passes, as the bearer.
    let resp = hub.send(resolve(both, Some(&double), "decision=approve".into())).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(approval_status(&hub.state, id), "approved");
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

    let resp = send(&app, get("/ui/runs", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains(&format!("href=\"/ui/runs/{sid}\"")), "{html}");
    assert!(html.contains(&format!("href=\"/ui/tasks/{task}\"")), "{html}");
    assert!(html.contains("aria-current=\"page\">Runs</a>"), "{html}");

    let resp = send(&app, get(&format!("/ui/runs/{sid}"), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains(&format!("<a href=\"/ui/tasks/{task}\">#{task}</a>")), "{html}");
    assert!(html.contains("builder-1") && html.contains("session_kind"), "{html}");

    // An unknown id is the tool's not-found, rendered on the page.
    let resp = send(&app, get("/ui/runs/no-such-run", None)).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(body_text(resp).await.contains("unknown run"));
}

#[tokio::test]
async fn run_filters_narrow_the_list() {
    let (app, state) = app(local_config());
    let mine = start_session(&state, "builder-1", None).await;
    let theirs = start_session(&state, "builder-2", None).await;
    call(&state, &local(), "session_end", json!({ "session_id": theirs, "status": "failed" })).await.unwrap();

    let page = |uri: &'static str| {
        let app = app.clone();
        async move {
            let resp = send(&app, get(uri, None)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            body_text(resp).await
        }
    };
    let all = page("/ui/runs").await;
    assert!(all.contains(&mine) && all.contains(&theirs), "{all}");

    let by_agent = page("/ui/runs?agent=builder-1").await;
    assert!(by_agent.contains(&mine) && !by_agent.contains(&theirs), "{by_agent}");
    assert!(by_agent.contains("value=\"builder-1\""), "{by_agent}");

    let by_status = page("/ui/runs?status=failed").await;
    assert!(by_status.contains(&theirs) && !by_status.contains(&mine), "{by_status}");

    let by_kind = page("/ui/runs?kind=dispatch").await;
    assert!(!by_kind.contains(&mine) && by_kind.contains("No runs."), "{by_kind}");

    // An unknown kind is dropped rather than refused.
    let bogus = page("/ui/runs?kind=bogus").await;
    assert!(bogus.contains(&mine), "{bogus}");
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

    let resp = send(&app, get("/ui/routines", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    for needle in [
        "Nightly &#60;sweep&#62;",
        "<span class=\"chip\">created</span>",
        &format!("<a href=\"/ui/tasks/{task}\">#{task}</a>"),
        "Quiet one",
        "<span class=\"chip warn\">paused</span>",
        "No fires yet.",
        "aria-current=\"page\">Routines</a>",
    ] {
        assert!(html.contains(needle), "lacks {needle:?}: {html}");
    }
    assert!(!html.contains("Nightly <sweep>"), "unescaped title");
}

#[tokio::test]
async fn refused_run_and_routine_reads_show_the_refusal() {
    let mut cfg = config();
    // A profile without the run tools.
    cfg.profiles.insert("builder-1".into(), "research".into());
    let (app, state) = app(cfg);
    let sid = start_session(&state, "builder-1", None).await;

    // The operator profile reads runs and routines (task #2936); research reads neither.
    let resp = send(&app, get("/ui/routines", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(!html.contains("is not available to your profile"), "{html}");
    let resp = send(&app, get("/ui/routines", Some(BUILDER_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains("routine_list is not available to your profile"));
    let resp = send(&app, get("/ui/runs", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains(&sid));

    let resp = send(&app, get("/ui/runs", Some(BUILDER_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("run_list is not available to your profile"), "{html}");
    assert!(!html.contains(&sid));

    let resp = send(&app, get(&format!("/ui/runs/{sid}"), Some(BUILDER_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let html = body_text(resp).await;
    assert!(html.contains("run_get is not available to your profile"), "{html}");
    assert!(html.contains("Run unavailable"), "{html}");
}

#[tokio::test]
async fn first_task_preview_and_failed_drafts_skip_board_reads() {
    let (app, state) = app(local_config());
    let csrf = csrf_cookie(&app, None).await;
    let post = |body: &str| form("/ui/tasks", None, Some(&csrf), Some(&csrf), body);
    let reads = || -> i64 {
        state
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM tool_calls WHERE tool='task_list'", [], |r| r.get(0))?)
            })
            .unwrap()
    };
    let inbox = body_text(send(&app, get("/ui/inbox", None)).await).await;
    assert!(inbox.contains("/ui/work?example=welcome"));
    let work = body_text(send(&app, get("/ui/work", None)).await).await;
    assert!(work.contains("try an example with two assistants"));
    assert_eq!(reads(), 6);
    let filtered = body_text(send(&app, get("/ui/work?project=empty", None)).await).await;
    assert!(!filtered.contains("try an example with two assistants"));
    assert!(filtered.contains(r#"name="project" value="empty""#));
    let before = reads();
    let preview = send(&app, get("/ui/work?example=welcome", None)).await;
    assert_eq!(preview.status(), StatusCode::OK);
    let html = body_text(preview).await;
    assert!(html.contains("new volunteers") && html.contains("bring a notebook"));
    assert!(html.contains(r#"action="/ui/tasks""#) && html.contains(r#"name="_csrf""#));

    assert!(html.contains("profile_status") && html.contains("Copy connection check"));
    assert_eq!(send(&app, get("/ui/static/handoff.js", None)).await.status(), StatusCode::OK);
    let marker = format!("uas_{}", "z".repeat(48));
    let invalid = format!(
        "title=My+invitation&notes=Keep+this+%3C%2Ftextarea%3E%3Cscript%3E+{marker}\
         &priority=high&project=demo&lane=writing&parent_id=oops"
    );
    let resp = send(&app, post(&invalid)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_text(resp).await;
    for s in [
        "Enter a number",
        "My invitation",
        "Keep this",
        "value=\"high\" selected",
        "value=\"demo\"",
        "value=\"writing\"",
        "value=\"oops\"",
        ua_core::redact::REDACTED_MARKER,
    ] {
        assert!(html.contains(s), "missing {s}");
    }
    assert!(!html.contains("</textarea><script>") && !html.contains(&marker));
    let resp = send(&app, post("title=+++&notes=Still+here")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(resp).await.contains("Still here"));
    assert_eq!(reads(), before);
    assert_eq!(task_count(&state), 0);
    assert_eq!(
        send(&app, post("title=My+invitation&notes=Still+here")).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(task_count(&state), 1);
}

#[tokio::test]
async fn two_assistants_can_draft_and_review_from_the_task_number_alone() {
    let (app, state) = app(local_config());
    let csrf = csrf_cookie(&app, None).await;
    let body = "title=Welcome+message&notes=Bring+a+notebook";
    let resp = send(&app, form("/ui/tasks", None, Some(&csrf), Some(&csrf), body)).await;
    let url = resp.headers()[header::LOCATION].to_str().unwrap();
    let html = body_text(send(&app, get(url, None)).await).await;
    assert!(html.contains(r#"class="panel handoff" open"#));
    assert_eq!(html.matches("data-copy-prompt").count(), 2);
    assert_eq!(html.matches("<textarea readonly").count(), 2);
    for field in html.split("<textarea readonly").skip(1) {
        let prompt = field.split("</textarea>").next().unwrap();
        assert!(
            prompt.contains("task #1")
                && prompt.contains("session_packet")
                && prompt.contains("task_comment")
        );
        assert!(!prompt.contains("Welcome message") && !prompt.contains("notebook"));
    }
    let writer = builder();
    let reviewer = Caller { label: "reviewer-2".into(), ..builder() };
    let list = json!({"action":"list","params":{"task_id":1}});
    for agent in [&writer, &reviewer] {
        let packet = call(&state, agent, "session_packet", json!({"task_id":1})).await.unwrap();
        assert_eq!(packet["task"]["notes"], "Bring a notebook");
        assert_eq!(packet["labels"]["transcript_included"], false);
    }
    let initial = call(&state, &writer, "task_comment", list.clone()).await.unwrap();
    assert_eq!(initial["comments"], json!([]));
    let write = json!({"action":"append","params":{"task_id":1,"body":"Welcome to our session!"}});
    call(&state, &writer, "task_comment", write).await.unwrap();
    let comments = call(&state, &reviewer, "task_comment", list.clone()).await.unwrap();
    let draft = &comments["comments"][0];
    assert_eq!(draft["author"], writer.label);
    assert_eq!(draft["body"], "Welcome to our session!");
    let review = json!({"action":"append","params":{
        "task_id":1,"parent_comment_id":draft["id"],"body":"Add the notebook reminder."
    }});
    call(&state, &reviewer, "task_comment", review).await.unwrap();
    let other = Caller { org_id: "other".into(), ..builder() };
    assert!(call(&state, &other, "task_comment", list).await.is_err());
    assert!(call(&state, &other, "session_packet", json!({"task_id":1})).await.is_err());
    let html = body_text(send(&app, get("/ui/tasks/1", None)).await).await;
    assert!(
        html.contains("reviewer-2")
            && html.contains("reply to #1")
            && html.contains("Add the notebook reminder.")
    );
    let t = call(&state, &local(), "task_add", json!({"title":"External request","untrusted":true}))
        .await
        .unwrap();
    let html =
        body_text(send(&app, get(&format!("/ui/tasks/{}?flash=task_created", t["id"]), None)).await).await;
    assert!(!html.contains("data-copy-prompt"));
}

#[tokio::test]
async fn control_center_summary_cards_match_metric_registry_and_work_chips_exclude_archived_and_parked() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    let (router, state) = app(cfg);

    // Seed 2 active open tasks in project "alpha" (1 high, 1 low), plus an archived
    // open+done task and a parked open task (all in project "alpha", priority "high")
    // that `task_list` excludes — `/ui/work` chips must match the visible cards!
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

    // /ui/inbox pending chip reflects the live `approval_pending` queue count (= 1)
    // with no attestation strip when no computation exists yet.
    let inbox_html = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert!(
        inbox_html.contains(r#"<h2 id="pending-h">Pending approvals <span class="chip">1</span></h2>"#),
        "{inbox_html}"
    );
    assert!(!inbox_html.contains("att-banner"), "{inbox_html}");

    // /ui/work unfiltered and filtered column chips match visible `task_list` cards
    // (excluding archived and parked tasks).
    let work_all = body_text(send(&router, get("/ui/work", None)).await).await;
    assert!(
        work_all.contains(r#"<h2 id="col-open"><span>Backlog</span> <span class="chip">2</span></h2>"#),
        "{work_all}"
    );
    assert!(
        work_all.contains(r#"<h2 id="col-done"><span>Done</span> <span class="chip">0</span></h2>"#),
        "{work_all}"
    );
    assert!(!work_all.contains("ArchivedOpen") && !work_all.contains("ParkedOpen"), "{work_all}");
    let work_project = body_text(send(&router, get("/ui/work?project=alpha", None)).await).await;
    assert!(
        work_project.contains(r#"<h2 id="col-open"><span>Backlog</span> <span class="chip">2</span></h2>"#),
        "{work_project}"
    );
    let work_high = body_text(send(&router, get("/ui/work?project=alpha&priority=high", None)).await).await;
    assert!(
        work_high.contains(r#"<h2 id="col-open"><span>Backlog</span> <span class="chip">1</span></h2>"#),
        "{work_high}"
    );
    let work_search = body_text(send(&router, get("/ui/work?q=A1", None)).await).await;
    assert!(
        work_search.contains(r#"<h2 id="col-open"><span>Backlog</span> <span class="chip">1</span></h2>"#),
        "{work_search}"
    );

    // Restricted profile (`public`, which denies `metric_query`) still renders /ui/inbox 200 OK via fallback.
    let mut cfg = config();
    cfg.enforce_auth = true;
    cfg.profiles.insert("pub-viewer".into(), "public".into());
    cfg.agent_tokens = Some(SecretString::from("pub-viewer:pub-tok-0001".to_string()));
    let (auth_router, _auth_state) = app(cfg);
    let resp = send(&auth_router, get("/ui/inbox", Some("pub-tok-0001"))).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn slice2_control_center_computation_attestation_badges_refusal_and_csrf_verify() {
    let mut cfg = local_config();
    cfg.profiles.insert("rev-1".into(), "reviewer".into());
    cfg.agent_tokens = Some(SecretString::from("rev-1:rev-tok-0001".to_string()));
    let (router, state) = app(cfg);
    let op = local();

    // Seed tasks + execute verified, stale, pending, and failed (tampered sentinel 99999) computations.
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
                    "UPDATE computation_receipts SET result_json = '[{\"dimensions\":{},\"value\":99999}]' \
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

    // 1. /ui/computations renders all 4 states cleanly and NEVER renders tampered sentinel 99999.
    let resp = send(&router, get("/ui/computations", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(body.contains(&format!("/ui/computations/{cid_verified}")), "{body}");
    assert!(body.contains("Attested"), "{body}");
    assert!(body.contains("Stale definition"), "{body}");
    assert!(body.contains("Not yet attested"), "{body}");
    assert!(body.contains("Attestation failed (tampered_receipt)"), "{body}");
    assert!(!body.contains("99999"), "failed tampered value must NEVER appear in /ui/computations: {body}");

    // 2. /ui/computations/{failed} refuses value and never leaks sentinel or result_salt.
    let f_resp = send(&router, get(&format!("/ui/computations/{cid_failed}"), None)).await;
    assert_eq!(f_resp.status(), StatusCode::OK);
    let f_body = body_text(f_resp).await;
    assert!(f_body.contains("Attestation failed (tampered_receipt)"), "{f_body}");
    assert!(!f_body.contains("99999"), "failed detail page must not render tampered value: {f_body}");
    assert!(!f_body.contains("result_salt"), "detail page must never leak result_salt: {f_body}");

    // 3. Unknown computation -> 404.
    let miss = send(&router, get("/ui/computations/01MISSING000000000000000000", None)).await;
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);

    // 4. /ui/memory/{id} renders clickable computation link.
    let m_body = body_text(send(&router, get(&format!("/ui/memory/{note_id}"), None)).await).await;
    assert!(m_body.contains(&format!("/ui/computations/{cid_verified}")), "{m_body}");

    // 5. /ui/inbox shows attestation failure banner for latest approval_queue_pending computation.
    let inbox_body = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert!(inbox_body.contains("Attestation failed (tampered_receipt)"), "{inbox_body}");

    // 6. Reviewer profile does not see Verify now button; POST /verify enforces CSRF and succeeds with token.
    let mut rev_cfg = config();
    rev_cfg.enforce_auth = true;
    rev_cfg.profiles.insert("rev-1".into(), "reviewer".into());
    rev_cfg.agent_tokens = Some(SecretString::from("rev-1:rev-tok-0001".to_string()));
    let (rev_router, _) = app(rev_cfg);
    let rev_body = body_text(send(&rev_router, get("/ui/computations", Some("rev-tok-0001"))).await).await;
    assert!(!rev_body.contains("Verify now"), "reviewer must not be shown Verify now button");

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

    let ok_verify = send(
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
    assert_eq!(ok_verify.status(), StatusCode::SEE_OTHER);
    let loc = ok_verify.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("flash=computation_verified"), "got location {loc}");

    let verified_after =
        body_text(send(&router, get(&format!("/ui/computations/{cid_pending}"), None)).await).await;
    assert!(verified_after.contains(r#"<span class="chip ok">Attested</span>"#), "{verified_after}");
}

#[tokio::test]
async fn slice2_inbox_headline_display_gates_and_post_verify_tamper() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg.human_identities = vec!["operator".into()];
    let (router, state) = app(cfg);
    let op = local();
    let human = Caller {
        label: "operator".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Ui,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };

    let pending_heading = |html: &str| -> String {
        let start = html.find(r#"<h2 id="pending-h">"#).expect("pending-h heading");
        let rest = &html[start..];
        let end = rest.find("</h2>").expect("closing h2") + 5;
        rest[..end].to_string()
    };

    // Seed a NONZERO live pending approval count (3 parked approvals).
    let a1 = park(&state, "Inbox gate one").await;
    let _a2 = park(&state, "Inbox gate two").await;
    let _a3 = park(&state, "Inbox gate three").await;

    // 1. No receipt yet: heading shows live count (`3`), NO receipt strip rendered.
    let html_none = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert_eq!(
        pending_heading(&html_none),
        r#"<h2 id="pending-h">Pending approvals <span class="chip">3</span></h2>"#
    );
    assert!(!html_none.contains("att-banner"), "no receipt means no strip: {html_none}");

    // 2. Pending (unverified) receipt with a sentinel value (`42424`) distinct from live count `3`:
    //    heading still shows live `3`, strip shows Unattested + Verify now, and NEVER renders `42424`.
    let p_exec = state
        .registry
        .call(
            &state.hub,
            &op,
            "computation_execute",
            json!({ "metric": "approval_queue_pending", "verify": false }),
        )
        .await
        .unwrap();
    let cid_pending = p_exec["computation_id"].as_str().unwrap().to_string();
    state
        .hub
        .db()
        .write_async({
            let cid = cid_pending.clone();
            move |tx| {
                tx.execute(
                    "UPDATE computation_receipts SET result_json = '[{\"dimensions\":{},\"value\":42424}]' \
                     WHERE computation_id = ?1",
                    [cid],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
    let html_pending = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert_eq!(
        pending_heading(&html_pending),
        r#"<h2 id="pending-h">Pending approvals <span class="chip">3</span></h2>"#
    );
    assert!(html_pending.contains("Unattested") && html_pending.contains("Verify now"), "{html_pending}");
    assert!(!html_pending.contains("42424"), "pending receipt must withhold its value: {html_pending}");

    // 3. Verified receipt at live count = 3, THEN resolve one approval so live count becomes 2:
    //    heading updates immediately to `2`, while the separate verified receipt strip still shows
    //    its own attested snapshot value (`3`) and `as_of`.
    let v_exec = state
        .registry
        .call(&state.hub, &op, "computation_execute", json!({ "metric": "approval_queue_pending" }))
        .await
        .unwrap();
    let cid_verified = v_exec["computation_id"].as_str().unwrap().to_string();
    state
        .registry
        .call(&state.hub, &human, "approval_resolve", json!({ "id": a1, "decision": "deny" }))
        .await
        .unwrap();
    let html_verified = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert_eq!(
        pending_heading(&html_verified),
        r#"<h2 id="pending-h">Pending approvals <span class="chip">2</span></h2>"#
    );
    assert!(html_verified.contains(&format!("/ui/computations/{cid_verified}")), "{html_verified}");
    assert!(
        html_verified.contains("<code>approval_queue_pending</code>: <strong>3</strong>"),
        "verified receipt strip must show its attested snapshot value (3): {html_verified}"
    );

    // 4. Stale receipt (executed with `as_of` > 90 days ago, verified without SQLite mutation):
    //    strip renders `Stale definition` + dimmed value, heading stays live `2`.
    let _stale_exec = state
        .registry
        .call(
            &state.hub,
            &op,
            "computation_execute",
            json!({ "metric": "approval_queue_pending", "as_of": "2020-01-01T00:00:00+00:00" }),
        )
        .await
        .unwrap();
    let html_stale = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert_eq!(
        pending_heading(&html_stale),
        r#"<h2 id="pending-h">Pending approvals <span class="chip">2</span></h2>"#
    );
    assert!(
        html_stale.contains("Stale definition")
            && html_stale
                .contains(r#"<span class="att-dimmed"><code>approval_queue_pending</code>: <strong>"#),
        "{html_stale}"
    );

    // 5. Post-verify tamper (mutating `result_json` AFTER a verified verdict without re-verifying):
    //    /ui/inbox strip, /ui/computations, and /ui/computations/{id} all fail closed as
    //    `tampered_receipt` and NEVER render sentinel `88888`, while /ui/inbox heading stays live `2`.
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
                    "UPDATE computation_receipts SET result_json = '[{\"dimensions\":{},\"value\":88888}]' \
                     WHERE computation_id = ?1",
                    [cid],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();

    let html_tampered_inbox = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert_eq!(
        pending_heading(&html_tampered_inbox),
        r#"<h2 id="pending-h">Pending approvals <span class="chip">2</span></h2>"#
    );
    assert!(html_tampered_inbox.contains("Attestation failed (tampered_receipt)"), "{html_tampered_inbox}");
    assert!(html_tampered_inbox.contains("failed figure withheld"), "{html_tampered_inbox}");
    assert!(!html_tampered_inbox.contains("88888"), "tampered value leaked on /ui/inbox");

    let html_tampered_list = body_text(send(&router, get("/ui/computations", None)).await).await;
    assert!(html_tampered_list.contains("Attestation failed (tampered_receipt)"), "{html_tampered_list}");
    assert!(!html_tampered_list.contains("88888"), "tampered value leaked on /ui/computations");

    let html_tampered_detail =
        body_text(send(&router, get(&format!("/ui/computations/{cid_tampered}"), None)).await).await;
    assert!(html_tampered_detail.contains("Attestation failed (tampered_receipt)"), "{html_tampered_detail}");
    assert!(!html_tampered_detail.contains("88888"), "tampered value leaked on /ui/computations/{{id}}");
}

#[tokio::test]
async fn slice1_inbox_reusable_passes_render_and_csrf_revoke() {
    let mut cfg = local_config();
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.agent_tokens = Some(SecretString::from("operator:op-tok-0001".to_string()));
    let (router, state) = app(cfg);

    // Enable `task_add` in default org allow-list and seed an active agent + live cred.
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    let aid_for_db = agent_id.clone();
    state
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
    };

    // 1. Park with verified session anchor and approve as `session`-scoped reusable pass.
    let err = ua_tools::approvals::with_verified_session_anchor(
        Some("cred:cred-ui-1".into()),
        state.registry.call(&state.hub, &dev, "task_add", json!({ "title": "UI reusable" })),
    )
    .await
    .unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = err else { panic!("{err:?}") };

    let resolved = state
        .registry
        .call(
            &state.hub,
            &op,
            "approval_resolve",
            json!({ "id": approval_id, "decision": "approve", "pass_scope": "session", "pass_max_uses": 5 }),
        )
        .await
        .unwrap();
    let pass_id = resolved["reusable_pass"]["id"].as_i64().unwrap();

    // 2. `/ui/inbox` lists the active reusable pass and its Revoke button.
    let inbox_html = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert!(inbox_html.contains(&format!(r#"id="reusable-pass-{pass_id}""#)), "{inbox_html}");
    assert!(inbox_html.contains("0 / 5"), "{inbox_html}");
    assert!(inbox_html.contains(&format!("/ui/approval-passes/{pass_id}/revoke")), "{inbox_html}");

    // 3. `POST /ui/approval-passes/{id}/revoke` enforces CSRF (403 without token) and
    //    requires an authorized approver (unverified local caller is 403; verified human is 303).
    let csrf_tok = csrf_cookie(&router, Some("op-tok-0001")).await;
    let no_csrf = send(
        &router,
        form(
            &format!("/ui/approval-passes/{pass_id}/revoke"),
            Some("op-tok-0001"),
            Some(&csrf_tok),
            None,
            "",
        ),
    )
    .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let anon_csrf = csrf_cookie(&router, None).await;
    let anon_rev = send(
        &router,
        form(
            &format!("/ui/approval-passes/{pass_id}/revoke"),
            None,
            Some(&anon_csrf),
            None,
            &format!("_csrf={anon_csrf}"),
        ),
    )
    .await;
    assert_eq!(anon_rev.status(), StatusCode::FORBIDDEN);

    let ok_rev = send(
        &router,
        form(
            &format!("/ui/approval-passes/{pass_id}/revoke"),
            Some("op-tok-0001"),
            Some(&csrf_tok),
            None,
            &format!("_csrf={csrf_tok}"),
        ),
    )
    .await;
    assert_eq!(ok_rev.status(), StatusCode::SEE_OTHER);
    let loc = ok_rev.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("flash=pass_revoked"), "got location {loc}");

    // 4. After revoke, `/ui/inbox` no longer lists the pass as active.
    let after_html = body_text(send(&router, get("/ui/inbox", None)).await).await;
    assert!(!after_html.contains(&format!(r#"id="reusable-pass-{pass_id}""#)), "{after_html}");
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

    // `/ui/approvals/{id}` uses `approvals::get_with_cfg` and renders the readable diff
    // with exact `+2 −0` counts (target + affected child), not raw JSON.
    let detail_resp = send(&router, get(&format!("/ui/approvals/{approval_id}"), Some(OPERATOR_TOKEN))).await;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_html = body_text(detail_resp).await;
    assert!(detail_html.contains("Change (+2 \u{2212}0 lines)"), "{detail_html}");
    assert!(detail_html.contains("+ tool: task_claim"), "{detail_html}");
    assert!(detail_html.contains("--- affected child profile: cfg-child"), "{detail_html}");
    assert!(!detail_html.contains("+ tool: task_list"), "{detail_html}");
    assert!(!detail_html.contains("Change ( lines)"), "{detail_html}");

    // `/ui/inbox` also renders the same readable diff.
    let inbox_resp = send(&router, get("/ui/inbox", Some(OPERATOR_TOKEN))).await;
    assert_eq!(inbox_resp.status(), StatusCode::OK);
    let inbox_html = body_text(inbox_resp).await;
    assert!(inbox_html.contains("Change (+2 \u{2212}0 lines)"), "{inbox_html}");
    assert!(inbox_html.contains("+ tool: task_claim"), "{inbox_html}");
    assert!(inbox_html.contains("--- affected child profile: cfg-child"), "{inbox_html}");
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

    let resp = hub.send(common::get(&format!("/ui/tasks/{middle}"), Some(&orgb_cookie), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = common::text_body(resp).await;
    assert!(html.contains("added by orgb-builder-renamed"), "expected renamed agent display: {html}");
    assert!(html.contains(&format!("added by {orphan_id}")), "expected raw-id fallback: {html}");
    assert!(!html.contains(&agent_id), "raw agent id must not appear when resolved: {html}");

    // `downstream` waits on `middle` (added by person member `orgb-owner`).
    let down_resp = hub.send(common::get(&format!("/ui/tasks/{downstream}"), Some(&orgb_cookie), None)).await;
    assert_eq!(down_resp.status(), StatusCode::OK);
    let down_html = common::text_body(down_resp).await;
    assert!(down_html.contains("added by orgb-owner"), "expected member display: {down_html}");
    assert!(!down_html.contains(&owner_uid), "raw user id must not appear when resolved: {down_html}");
}
