//! Read-only `/api/costs` JSON endpoint and `/ui/costs` Control Center page
//! (`docs/cost-ledger.md` §10, slice S4, task #3080).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, Profile};
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

const OPERATOR_TOKEN: &str = "operator-cost-token-0001";
const BUILDER_A_TOKEN: &str = "builder-a-cost-token-0002";
const BUILDER_B_TOKEN: &str = "builder-b-cost-token-0003";

fn setup() -> (Router, AppState) {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = true;
    cfg.agent_tokens = Some(SecretString::from(format!(
        "operator:{OPERATOR_TOKEN},builder-a:{BUILDER_A_TOKEN},builder-b:{BUILDER_B_TOKEN}"
    )));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg.profiles.insert("builder-a".into(), "developer".into());
    cfg.profiles.insert("builder-b".into(), "developer".into());
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    (ua_server::router(state.clone(), CancellationToken::new()), state)
}

async fn send(app: &Router, uri: &str, token: Option<&str>) -> Response<Body> {
    let mut req = Request::get(uri);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
}

async fn body_text(resp: Response<Body>) -> String {
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn body_json(resp: Response<Body>) -> Value {
    serde_json::from_str(&body_text(resp).await).unwrap()
}

#[tokio::test]
async fn api_costs_and_ui_costs_enforce_auth_and_scope_and_group_by_session() {
    let (app, state) = setup();

    // Unauthenticated request refused.
    let unauth = send(&app, "/api/costs", None).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Record spend for builder-a and builder-b via governed Registry::call.
    let caller_a = Caller {
        label: "builder-a".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let caller_b = Caller { label: "builder-b".into(), ..caller_a.clone() };

    state
        .registry
        .call(
            &state.hub,
            &caller_a,
            "cost_record",
            json!({
                "idempotency_key": "ba-1",
                "source": "harness_reported",
                "billing": "api",
                "session_id": "sess-alpha",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "input_tokens": 1000,
                "output_tokens": 250,
                "cost_usd": "0.0125"
            }),
        )
        .await
        .unwrap();
    state
        .registry
        .call(
            &state.hub,
            &caller_b,
            "cost_record",
            json!({
                "idempotency_key": "bb-1",
                "source": "harness_reported",
                "billing": "unknown",
                "session_id": "sess-beta",
                "provider": "openai",
                "model": "gpt-5.2-codex",
                "input_tokens": 500,
                "output_tokens": 100
            }),
        )
        .await
        .unwrap();

    // Operator sees org-wide rollup grouped by session.
    let resp_op = send(&app, "/api/costs?group_by=session", Some(OPERATOR_TOKEN)).await;
    assert_eq!(resp_op.status(), StatusCode::OK);
    let body_op = body_json(resp_op).await;
    assert_eq!(body_op["scope"], "org", "{body_op}");
    assert_eq!(body_op["group_by"], "session");
    assert_eq!(body_op["totals"]["runs"], 2);
    assert_eq!(body_op["totals"]["priced_microusd"], 12_500);
    assert_eq!(body_op["totals"]["unknown_cost_runs"], 1);

    // Non-operator sees only own spend.
    let resp_a = send(&app, "/api/costs?group_by=session", Some(BUILDER_A_TOKEN)).await;
    assert_eq!(resp_a.status(), StatusCode::OK);
    let body_a = body_json(resp_a).await;
    assert_eq!(body_a["scope"], "own", "{body_a}");
    assert_eq!(body_a["totals"]["runs"], 1);
    assert_eq!(body_a["totals"]["priced_microusd"], 12_500);
    assert_eq!(body_a["groups"].as_array().unwrap().len(), 1);
    assert_eq!(body_a["groups"][0]["key"], "sess-alpha");

    // Invalid group_by returns 400 (from Registry::call validation).
    let bad = send(&app, "/api/costs?group_by=bogus", Some(OPERATOR_TOKEN)).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Server-rendered UI `/ui/costs?group_by=session` shows exact USD, session keys, and JSON link.
    let ui_op = send(&app, "/ui/costs?group_by=session", Some(OPERATOR_TOKEN)).await;
    assert_eq!(ui_op.status(), StatusCode::OK);
    let html_op = body_text(ui_op).await;
    assert!(html_op.contains("$0.0125"), "{html_op}");
    assert!(html_op.contains("sess-alpha"), "{html_op}");
    assert!(html_op.contains("sess-beta"), "{html_op}");
    assert!(html_op.contains("/api/costs?group_by=session"), "{html_op}");

    // Non-operator `/ui/costs` never sees builder-b's session.
    let ui_a = send(&app, "/ui/costs?group_by=session", Some(BUILDER_A_TOKEN)).await;
    assert_eq!(ui_a.status(), StatusCode::OK);
    let html_a = body_text(ui_a).await;
    assert!(html_a.contains("sess-alpha"), "{html_a}");
    assert!(!html_a.contains("sess-beta"), "{html_a}");
}
