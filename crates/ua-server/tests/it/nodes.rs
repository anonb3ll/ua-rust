//! The node device plane over HTTP: who may register and heartbeat, the
//! refusal shapes a node keys on, and the read-only listing.

use crate::common;

use axum::http::StatusCode;
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::json;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};

const BUILDER: &str = "builder-1-test-token-0001";
const OTHER: &str = "builder-2-test-token-0002";
const OPERATOR: &str = "operator-test-token-0003";
const PUBLIC: &str = "public-test-token-0004";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER},builder-2:{OTHER},operator:{OPERATOR},viewer-1:{PUBLIC}"
    )));
    cfg.profiles.insert("viewer-1".into(), "public".into());
    cfg
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

async fn post(
    hub: &TestHub,
    path: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let auth = token.map(bearer);
    let headers: Vec<(&str, &str)> = auth.as_deref().map(|a| vec![("authorization", a)]).unwrap_or_default();
    let resp = hub.send(post_json(path, &body, &headers)).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

#[tokio::test]
async fn an_agent_registers_heartbeats_and_lists_its_node() {
    let hub = TestHub::new(config());
    let facts = json!({ "backends": ["codex"], "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }] });
    let (status, v) = post(
        &hub,
        "/api/node/register",
        Some(BUILDER),
        json!({ "node": "node-a", "facts": facts, "version": "0.1.0" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["agent"], "builder-1");
    assert_eq!(v["first_registration"], true);

    let (status, v) = post(
        &hub,
        "/api/node/heartbeat",
        Some(BUILDER),
        json!({ "node": "node-a", "running": null, "progress": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["cancel"], json!([]));

    // The owner sees full facts; another agent a summary without paths.
    let v = json_body(hub.send(get("/api/nodes", None, Some(OTHER))).await).await;
    assert_eq!(v["nodes"][0]["detail"], "summary");
    assert_eq!(v["nodes"][0]["status"], "live");
    assert!(!v.to_string().contains("/srv/work"), "{v}");
    let resp = hub.send(get("/api/nodes", None, Some(BUILDER))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = json_body(resp).await;
    assert_eq!(v["nodes"][0]["node"], "node-a");
    assert_eq!(v["nodes"][0]["detail"], "full");
    assert_eq!(v["nodes"][0]["status"], "live");
    assert_eq!(v["nodes"][0]["backends"], json!(["codex"]));
    assert_eq!(v["nodes"][0]["worktree_roots"], json!(["/srv/work"]));
    assert_eq!(v["retired_nodes"], json!([]));
}

#[tokio::test]
async fn only_an_authenticated_agent_owns_a_node() {
    let hub = TestHub::new(config());
    let (status, _) = post(&hub, "/api/node/register", None, json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, v) = post(&hub, "/api/node/register", Some(OPERATOR), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "agent_identity_required");

    // The owner comes from the credential, never the body.
    let (status, v) =
        post(&hub, "/api/node/register", Some(OTHER), json!({ "node": "node-a", "agent": "builder-1" }))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    let (status, _) = post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, v) = post(&hub, "/api/node/heartbeat", Some(OTHER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "node_owned_elsewhere");

    let (status, v) = post(&hub, "/api/node/heartbeat", Some(BUILDER), json!({ "node": "node-z" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not registered"), "{v}");
}

#[tokio::test]
async fn a_retired_node_is_refused_with_node_retired() {
    let hub = TestHub::new(config());
    let (status, _) = post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK);

    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &operator,
            "coordination_manage",
            json!({ "action": "node_retire", "params": { "node": "node-a", "reason": "decommissioned" } }),
        )
        .await
        .unwrap();

    for path in ["/api/node/heartbeat", "/api/node/register"] {
        let (status, v) = post(&hub, path, Some(BUILDER), json!({ "node": "node-a" })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {v}");
        assert_eq!(v["code"], "node_retired", "{path}");
    }
    let v = json_body(hub.send(get("/api/nodes", None, Some(BUILDER))).await).await;
    assert_eq!(v["nodes"], json!([]));
    assert_eq!(v["retired_nodes"][0]["node"], "node-a");
}

#[tokio::test]
async fn work_round_trips_through_the_device_plane() {
    let hub = TestHub::new(config());
    let facts = json!({ "backends": ["codex"], "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }] });
    let (status, _) =
        post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK);

    // Another agent asks for work on the node: parked for a human.
    let ask =
        json!({ "node": "node-a", "backend": "codex", "prompt": "run the tests", "cwd": "/srv/work/repo" });
    let (status, v) = post(&hub, "/api/node/dispatch", Some(OTHER), ask.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["tool"], "node_dispatch");
    let human = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &human,
            "approval_resolve",
            json!({ "id": v["approval_id"], "decision": "approve" }),
        )
        .await
        .unwrap();
    let (status, v) = post(&hub, "/api/node/dispatch", Some(OTHER), ask).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let id = v["item_id"].as_str().unwrap().to_string();

    // Another agent cannot take the node's work.
    let (status, v) = post(&hub, "/api/node/claim", Some(OTHER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "node_owned_elsewhere");
    let (status, v) =
        post(&hub, "/api/node/claim", Some(BUILDER), json!({ "node": "node-a", "wait_s": 0 })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["item"]["item_id"], id);

    // A receipt must name the attempt it reports.
    let (status, v) = post(
        &hub,
        "/api/node/receipt",
        Some(BUILDER),
        json!({ "node": "node-a", "item_id": id, "receipt": { "status": "finished" } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let receipt =
        json!({ "node": "node-a", "item_id": id, "receipt": { "status": "finished", "attempt": 1 } });
    let (status, v) = post(&hub, "/api/node/receipt", Some(BUILDER), receipt.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let (status, v) = post(&hub, "/api/node/receipt", Some(BUILDER), receipt).await;
    assert_eq!(status, StatusCode::OK, "a retried receipt is not new: {v}");
    assert_eq!(v["duplicate"], true);

    // The listing carries the requester's recent work.
    let v = json_body(hub.send(get("/api/nodes", None, Some(OTHER))).await).await;
    assert_eq!(v["recent_items"][0]["item_id"], id, "{v}");

    // The wake poll needs the current offer protocol; the config bundle
    // answers with no bundle until one is published.
    let (status, v) = post(&hub, "/api/node/wake", Some(BUILDER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let (status, v) = post(&hub, "/api/node/config", Some(BUILDER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["bundle"], serde_json::Value::Null);
}

#[tokio::test]
async fn a_coded_conflict_keeps_its_code_over_http() {
    let hub = TestHub::new(config());
    let facts = json!({ "backends": ["codex"] });
    post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a", "facts": facts })).await;
    let ask = json!({ "node": "node-a", "backend": "claude", "prompt": "p", "cwd": "/srv" });
    let (status, v) = post(&hub, "/api/node/dispatch", Some(OTHER), ask).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "backend_unavailable");
}

#[tokio::test]
async fn a_refused_listing_answers_in_the_node_error_shape() {
    let hub = TestHub::new(config());
    let resp = hub.send(get("/api/nodes", None, Some(PUBLIC))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let v = json_body(resp).await;
    assert_eq!(v["code"], "profile_denied", "{v}");
    assert_eq!(v["nodes"], json!([]));
    assert!(v["error"].is_string());
}

#[tokio::test]
async fn a_retired_agents_static_token_is_refused_until_it_is_unretired() {
    let hub = TestHub::new(config());
    let (status, _) = post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK);

    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let manage = |action: &'static str| json!({ "action": action, "params": { "agent": "builder-1", "reason": "decommissioned" } });
    hub.state
        .registry
        .call(&hub.state.hub, &operator, "coordination_manage", manage("agent_retire"))
        .await
        .unwrap();

    // A token in configuration cannot be revoked; the retirement refuses it.
    let (status, _) =
        post(&hub, "/api/node/heartbeat", Some(BUILDER), json!({ "node": "node-a", "running": null })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let resp = hub.send(get("/api/nodes", None, Some(OTHER))).await;
    assert_eq!(resp.status(), StatusCode::OK, "another agent is unaffected");

    hub.state
        .registry
        .call(&hub.state.hub, &operator, "coordination_manage", manage("agent_unretire"))
        .await
        .unwrap();
    let (status, _) =
        post(&hub, "/api/node/heartbeat", Some(BUILDER), json!({ "node": "node-a", "running": null })).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_node_long_polls_checks_and_reports_a_wake_over_http() {
    let hub = TestHub::new(config());
    let (status, v) = post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "box" })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["hub_features"].as_array().unwrap().contains(&json!("node_wake_v3")), "{v}");

    let as_caller = |label: &str, kind: ActorKind| Caller {
        label: label.into(),
        kind,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let (reg, h) = (&hub.state.registry, &hub.state.hub);
    // The node wakes only its own agent's sessions.
    let session = reg
        .call(
            h,
            &as_caller("builder-1", ActorKind::Agent),
            "session_start",
            json!({ "kind": "interactive", "external_session_id": "native-1", "host": "box.local" }),
        )
        .await
        .unwrap();
    let sid = session["session_id"].as_str().unwrap().to_string();
    let manage = |action: &str| json!({ "action": action, "params": { "session_id": sid } });
    reg.call(
        h,
        &as_caller("builder-1", ActorKind::Agent),
        "coordination_manage",
        manage("session_wake_opt_in"),
    )
    .await
    .unwrap();
    reg.call(
        h,
        &as_caller("operator", ActorKind::Human),
        "coordination_manage",
        manage("session_wake_grant"),
    )
    .await
    .unwrap();
    reg.call(
        h,
        &as_caller("builder-2", ActorKind::Agent),
        "message_send",
        json!({ "act": "request", "to_agent": "builder-1", "body": "look" }),
    )
    .await
    .unwrap();
    h.db()
        .write(|tx| {
            tx.execute_batch(
                "UPDATE message_index SET created_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now', '-90 seconds')",
            )?;
            Ok(())
        })
        .unwrap();

    let (status, v) = post(
        &hub,
        "/api/node/wake",
        Some(BUILDER),
        json!({ "node": "box", "wait_s": 0, "offer_version": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let offer = v["wakes"][0].clone();
    assert_eq!(offer["session_id"], sid.as_str(), "{v}");
    let echo = json!({
        "node": "box", "session_id": sid, "seq": offer["newest_seq"],
        "expires_at": offer["expires_at"], "offer_id": offer["offer_id"],
    });
    let (status, v) = post(&hub, "/api/node/wake/check", Some(BUILDER), echo.clone()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["valid"], true);
    let mut receipt = echo;
    receipt["outcome"] = json!("delivered");
    receipt["delivered_at"] = json!(ua_core::time::now_ms() as f64 / 1000.0);
    let (status, v) = post(&hub, "/api/node/wake/receipt", Some(BUILDER), receipt.clone()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["recorded"], true);
    let (status, v) = post(&hub, "/api/node/wake/receipt", Some(BUILDER), receipt.clone()).await;
    assert_eq!((status, v["duplicate"].clone()), (StatusCode::OK, json!(true)), "{v}");

    // Another agent's token cannot speak for the node.
    let (status, v) = post(&hub, "/api/node/wake/receipt", Some(OTHER), receipt).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "node_owned_elsewhere");
}

#[tokio::test]
async fn action_node_session_drives_start_cancel_restart_and_fails_closed() {
    let mut cfg = config();
    let stranger_tok = "stranger-node-session-tok-0001";
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER},builder-2:{OTHER},operator:{OPERATOR},viewer-1:{PUBLIC},stranger-1:{stranger_tok}"
    )));
    cfg.profiles.insert("operator".into(), "operator".into());
    let hub = TestHub::new(cfg);

    let facts = json!({ "backends": ["codex"], "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }] });
    let (status, v) =
        post(&hub, "/api/node/register", Some(BUILDER), json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // Unauthenticated fails closed (401).
    let (status, _) = post(&hub, "/api/action/node-session", None, json!({ "action": "start" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unknown / missing / non-string actions fail closed (400).
    for bad in [
        json!({}),
        json!({ "action": 42 }),
        json!({ "action": "unknown" }),
        json!({ "action": "followup", "item_id": "nd-0123456789abcdef" }),
    ] {
        let (status, v) = post(&hub, "/api/action/node-session", Some(OTHER), bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // Unknown fields and caller-supplied non-null run_id fail closed (400).
    let (status, v) = post(
        &hub,
        "/api/action/node-session",
        Some(OTHER),
        json!({
            "action": "start",
            "node": "node-a",
            "backend": "codex",
            "prompt": "run tests",
            "cwd": "/srv/work/repo",
            "bogus": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    let (status, v) = post(
        &hub,
        "/api/action/node-session",
        Some(OTHER),
        json!({
            "action": "start",
            "node": "node-a",
            "backend": "codex",
            "prompt": "run tests",
            "cwd": "/srv/work/repo",
            "run_id": "run-spoof",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    // Profile gating goes through Registry::call (`public` profile is refused).
    let start_req = json!({
        "action": "start",
        "node": "node-a",
        "backend": "codex",
        "prompt": "run tests",
        "cwd": "/srv/work/repo",
        "model": null,
        "timeout_s": 600,
        "task_id": null,
        "run_id": null,
    });
    let (status, v) = post(&hub, "/api/action/node-session", Some(PUBLIC), start_req.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");

    // Start: approval-gated (202 pending) -> human approves -> retry queues (201).
    let (status, pending) = post(&hub, "/api/action/node-session", Some(OTHER), start_req.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{pending}");
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["tool"], "node_dispatch");
    let aid = pending["approval_id"].as_i64().unwrap();

    let (status, resolved) = post(
        &hub,
        "/api/action/approval",
        Some(OPERATOR),
        json!({ "id": aid, "decision": "approve", "reason": "ok" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");

    let (status, queued) = post(&hub, "/api/action/node-session", Some(OTHER), start_req).await;
    assert_eq!(status, StatusCode::CREATED, "{queued}");
    let item_id = queued["item_id"].as_str().unwrap().to_string();
    assert_eq!(queued["node"], "node-a");
    assert_eq!(queued["status"], "queued");
    assert!(queued["created_at"].is_string());

    // Cancel: unrelated agent is denied (403); requester cancels cleanly (200).
    let (status, v) = post(
        &hub,
        "/api/action/node-session",
        Some(stranger_tok),
        json!({ "action": "cancel", "item_id": item_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");

    let (status, cancelled) = post(
        &hub,
        "/api/action/node-session",
        Some(OTHER),
        json!({ "action": "cancel", "item_id": item_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["item_id"], item_id);
    assert_eq!(cancelled["cancel_requested"], true);
    assert_eq!(cancelled["status"], "cancelled");

    // Restart: terminal item queues behind a fresh approval (202 -> approve -> 201).
    let restart_req = json!({ "action": "restart", "item_id": item_id });
    let (status, r_pending) = post(&hub, "/api/action/node-session", Some(OTHER), restart_req.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{r_pending}");
    assert_eq!(r_pending["status"], "pending");
    assert_eq!(r_pending["tool"], "node_dispatch");
    let r_aid = r_pending["approval_id"].as_i64().unwrap();

    let (status, r_resolved) = post(
        &hub,
        "/api/action/approval",
        Some(OPERATOR),
        json!({ "id": r_aid, "decision": "approve", "reason": "restart ok" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r_resolved}");

    let (status, restarted) = post(&hub, "/api/action/node-session", Some(OTHER), restart_req).await;
    assert_eq!(status, StatusCode::CREATED, "{restarted}");
    assert_ne!(restarted["item_id"], item_id);
    assert_eq!(restarted["restarted_from"], item_id);
    assert_eq!(restarted["status"], "queued");
}

/// `/api/nodes/*` beyond list and acceptance is retired by disposition, not a
/// pending port: the refusal says where the redesign lives, so a Control
/// Center client is not left waiting for a route that will not arrive.
#[tokio::test]
async fn native_session_routes_read_as_retired_not_unbuilt() {
    let hub = TestHub::new(config());
    let resp = hub.send(get("/api/nodes/abc/sessions", None, Some(OTHER))).await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let v = json_body(resp).await;
    assert_eq!(v["error"], "not_implemented");
    assert_eq!(v["capability"], "nodes");
    let message = v["message"].as_str().unwrap_or_default();
    assert!(message.contains("docs/parity.md"), "{v}");
    assert!(message.contains("node work queue"), "{v}");
}
