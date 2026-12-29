//! Work proposals, deferred learning proposals and one-release migration
//! responses for retired tools and HTTP routes.

use crate::common;

use axum::http::StatusCode;
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::Config;

const BUILDER: &str = "builder-1-test-token-0001";
const OTHER: &str = "builder-2-test-token-0002";
const PUBLIC: &str = "public-test-token-0004";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.agent_tokens =
        Some(SecretString::from(format!("builder-1:{BUILDER},builder-2:{OTHER},viewer-1:{PUBLIC}")));
    cfg.profiles.insert("viewer-1".into(), "public".into());
    cfg
}

async fn read(hub: &TestHub, path: &str, token: &str) -> (StatusCode, Value) {
    let resp = hub.send(get(path, None, Some(token))).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn post(hub: &TestHub, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let resp = hub.send(post_json(path, &body, &[("authorization", auth.as_str())])).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn file(hub: &TestHub, token: &str, title: &str) -> String {
    let args = json!({ "action": "work_proposal_file", "params": {
        "title": title,
        "items": [{ "title": "Pin the actions" }, { "title": "Rotate the key" }],
    } });
    let (status, v) = post(hub, "/api/tools/coordination_manage", token, args).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["proposal"]["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn work_proposals_are_read_through_coordination_manage() {
    let hub = TestHub::new(config());
    let first = file(&hub, BUILDER, "Hardening batch").await;
    let second = file(&hub, OTHER, "Cleanup batch").await;

    // The list: newest first, filtered as the tool filters.
    let (status, v) = read(&hub, "/api/work-proposals", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let ids: Vec<&str> =
        v["proposals"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [second.as_str(), first.as_str()]);
    assert_eq!(v["proposals"][0]["status"], "pending");

    let (status, v) = read(&hub, "/api/work-proposals?proposer=builder-1&limit=100", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let ids: Vec<&str> =
        v["proposals"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [first.as_str()]);
    let (status, v) = read(&hub, "/api/work-proposals?status=withdrawn", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["proposals"], json!([]));

    // The detail carries the items.
    let (status, v) = read(&hub, &format!("/api/work-proposals/{first}"), BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["proposal"]["id"], first.as_str());
    assert_eq!(v["proposal"]["items"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["proposal"]["items"][0]["title"], "Pin the actions");
}

#[tokio::test]
async fn work_proposal_routes_refuse_what_the_python_routes_refuse() {
    let hub = TestHub::new(config());
    let pid = file(&hub, BUILDER, "Hardening batch").await;
    for (path, why) in [
        ("/api/work-proposals?colour=red", "unknown work-proposal query parameter(s): colour"),
        ("/api/work-proposals?limit=ten", "limit must be an integer"),
        ("/api/work-proposals?limit=1&limit=2", "duplicate limit query parameter"),
    ] {
        let (status, v) = read(&hub, path, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {v}");
        assert_eq!(v["error"], why, "{path}");
    }
    // The tool's own bounds hold.
    for path in ["/api/work-proposals?limit=0", "/api/work-proposals?status=lost"] {
        let (status, v) = read(&hub, path, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {v}");
        assert_eq!(v["code"], "invalid_argument", "{path}: {v}");
    }
    let (status, v) = read(&hub, &format!("/api/work-proposals/{pid}?x=1"), BUILDER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let long = "p".repeat(65);
    let (status, v) = read(&hub, &format!("/api/work-proposals/{long}"), BUILDER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let (status, v) = read(&hub, "/api/work-proposals/wp-missing", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");

    // The profile applies: a public caller may not call coordination_manage.
    let (status, v) = read(&hub, "/api/work-proposals", PUBLIC).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    // A credential is needed.
    let resp = hub.send(get("/api/work-proposals", None, None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn learning_proposals_are_deferred() {
    let hub = TestHub::new(config());
    let (status, v) = read(&hub, "/api/proposals", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{v}");
    assert_eq!(v["error"], "not_implemented");
    assert_eq!(v["capability"], "learning_proposals");
    let msg = v["message"].as_str().unwrap();
    assert!(msg.contains("docs/parity.md") && msg.contains("/api/work-proposals"), "{msg}");
}

#[tokio::test]
async fn retired_routes_require_auth_and_point_to_the_alternative() {
    let hub = TestHub::new(config());
    for path in ["/api/org-proposals", "/api/org-proposals?limit=200", "/api/org-proposals/op-1"] {
        assert_eq!(hub.send(get(path, None, None)).await.status(), StatusCode::UNAUTHORIZED);
        let (status, v) = read(&hub, path, BUILDER).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {v}");
        assert_eq!(v["reason_code"], "route_not_ported");
        assert!(v["message"].as_str().unwrap().contains("/api/work-proposals"));
    }
    let path = "/api/llm/v1/chat/completions";
    let args = json!({"messages": [{"content": "private-input"}]});
    assert_eq!(hub.send(post_json(path, &args, &[])).await.status(), StatusCode::UNAUTHORIZED);
    let (status, v) = post(&hub, path, BUILDER, args).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["reason_code"], "route_not_ported");
    assert!(v["message"].as_str().unwrap().contains("provider directly"));
    assert!(!v.to_string().contains("private-input"));

    let capture_path = "/api/session-capture";
    let capture_args = json!({
        "transcript_path": "/tmp/private-transcript.jsonl",
        "cwd": "/tmp/work",
        "project": "demo"
    });
    assert_eq!(
        hub.send(post_json(capture_path, &capture_args, &[])).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let (status, v) = post(&hub, capture_path, BUILDER, capture_args).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["reason_code"], "route_not_ported");
    assert!(v["message"].as_str().unwrap().contains("/api/tools/memory_save"));
    assert!(!v.to_string().contains("private-transcript.jsonl"));
}

#[tokio::test]
async fn deferred_and_retired_tool_calls_are_distinct() {
    let hub = TestHub::new(config());
    let args = json!({ "server_id": "github-app-default" });
    let (status, v) = post(&hub, "/api/tools/horizon2_server_revoke", BUILDER, args).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{v}");
    assert_eq!(v["error"], "not_implemented");
    assert_eq!(v["reason_code"], "tool_deferred");
    let (status, v) =
        post(&hub, "/api/tools/org_proposal", BUILDER, json!({ "action": "list", "params": {} })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["reason_code"], "tool_not_ported");
    assert!(v["message"].as_str().unwrap().contains("work_proposal_file"), "{v}");
}
