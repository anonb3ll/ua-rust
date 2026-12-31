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

#[tokio::test]
async fn work_proposal_cookie_session_with_enforce_profile_and_policy_file() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "version: 2\nrules:\n  - name: dispatch_rate\n    type: rate_limit\n    tool: dispatch_task\n    \
         max_calls: 20\n    window_seconds: 600\n",
    )
    .unwrap();

    let mut cfg = config();
    cfg.home = dir.path().join("home");
    cfg.enforce_auth = true;
    cfg.policy_file = Some(policy_path);
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.profiles.insert("builder-1".into(), "developer".into());
    let hub = TestHub::new(cfg);

    // Agent files a proposal with goal + planned_run.
    let args = json!({
        "action": "work_proposal_file",
        "params": {
            "title": "Control Center plan",
            "goal": "List the largest files safely",
            "items": [{
                "title": "Inspect web/src",
                "notes": "Read-only check.",
                "planned_run": {
                    "agent": "builder-1",
                    "node": "workstation",
                    "backend": "agy",
                    "cwd": "/srv/work/repo",
                    "timeout_s": 180
                }
            }]
        }
    });
    let (status, filed) = post(&hub, "/api/tools/coordination_manage", BUILDER, args).await;
    assert_eq!(status, StatusCode::OK, "{filed}");
    let pid = filed["proposal"]["id"].as_str().unwrap().to_string();

    // HTTP /api/work-proposals and /api/work-proposals/{id} surface goal and planned_run.
    let (status, list) = read(&hub, "/api/work-proposals", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["proposals"][0]["goal"], "List the largest files safely");
    let (status, detail) = read(&hub, &format!("/api/work-proposals/{pid}"), BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["proposal"]["goal"], "List the largest files safely");
    assert_eq!(detail["proposal"]["items"][0]["planned_run"]["agent"], "builder-1");
    assert_eq!(detail["proposal"]["items"][0]["planned_run"]["cwd"], "/srv/work/repo");

    // Hub owner signs in with a real cookie session (coordinator + enforce_profile + policy file),
    // sees the pending plan in needs_you, and approves it.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let resp = hub
        .send(post_json(
            "/api/tools/coordination_manage",
            &json!({ "action": "needs_you", "params": {} }),
            &headers,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let ny = json_body(resp).await;
    assert_eq!(ny["sources"]["plans"], json!({ "total": 1, "shown": 1 }), "{ny}");
    assert!(ny["rows"].as_array().unwrap().iter().any(|r| r["kind"] == "plan" && r["id"] == pid), "{ny}");

    let resp = hub
        .send(post_json(
            "/api/tools/coordination_manage",
            &json!({
                "action": "work_proposal_decide",
                "params": { "proposal_id": pid, "decisions": [{ "index": 0, "approve": true }] }
            }),
            &headers,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let decided = json_body(resp).await;
    let tid = decided["proposal"]["items"][0]["task_id"].as_i64().unwrap();
    let (next_owner, worktree_path): (Option<String>, Option<String>) = hub
        .state
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT next_owner, worktree_path FROM tasks WHERE id = ?1", [tid], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
        })
        .unwrap();
    assert_eq!(next_owner.as_deref(), Some("builder-1"));
    assert_eq!(worktree_path.as_deref(), Some("/srv/work/repo"));
}

/// The whole path as the hub owner and two agents use it (#3491): a cookie
/// session with an enforced profile, a policy file, and each agent's own
/// bearer token.
#[tokio::test]
async fn an_owner_approves_a_plan_with_its_start_in_the_browser_and_the_lead_starts_it() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        "version: 2\nrules:\n  - name: dispatch_rate\n    type: rate_limit\n    tool: dispatch_task\n    \
         max_calls: 20\n    window_seconds: 600\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.home = dir.path().join("home");
    cfg.policy_file = Some(policy);
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.plan_start_approval_enabled = true;
    let hub = TestHub::new(cfg);
    let tool = async |token: &str, name: &str, args: Value| {
        post(&hub, &format!("/api/tools/{name}"), token, args).await
    };

    // builder-1 owns the node and does the work; builder-2 leads.
    let facts = json!({ "backends": ["agy"], "worktree_roots": [
        { "path": "/srv/work", "realpath": "/srv/work", "exists": true }] });
    let (status, v) = tool(BUILDER, "node_register", json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    for token in [BUILDER, OTHER] {
        let (status, v) = tool(token, "session_start", json!({ "kind": "interactive" })).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let plan = json!({ "action": "work_proposal_file", "params": { "title": "Plan", "items": [
        { "title": "One", "notes": "Do it.", "planned_run": {
            "agent": "builder-1", "node": "node-a", "backend": "agy", "cwd": "/srv/work/a" } }] } });
    let (status, v) = tool(OTHER, "coordination_manage", plan).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let pid = v["proposal"]["id"].clone();

    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let click = async |action: &str, params: Value| {
        let body = json!({ "action": action, "params": params });
        let resp = hub.send(post_json("/api/tools/coordination_manage", &body, &headers)).await;
        let status = resp.status();
        (status, json_body(resp).await)
    };
    let decisions = json!([{ "index": 0, "approve": true }]);
    let ask = json!({ "proposal_id": pid, "decisions": decisions });
    let (status, v) = click("work_proposal_start_preview", ask).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let sha = v["preview"]["preview_sha256"].clone();
    let decide = json!({ "proposal_id": pid, "decisions": decisions,
                         "starts": { "expected_preview_sha256": sha } });
    // The lead's own token cannot do what the click does.
    let (status, v) =
        tool(OTHER, "coordination_manage", json!({ "action": "work_proposal_decide", "params": decide }))
            .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let (status, v) = click("work_proposal_decide", decide).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let get = json!({ "action": "work_proposal_get", "params": { "proposal_id": pid } });
    let (_, v) = tool(OTHER, "coordination_manage", get.clone()).await;
    let args = v["proposal"]["starts"][0]["start_args"].clone();
    let (status, out) = tool(OTHER, "dispatch_task", args.clone()).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, v) = tool(BUILDER, "node_claim", json!({ "node": "node-a" })).await;
    assert_eq!((status, &v["item"]["run_id"]), (StatusCode::OK, &out["run_id"]), "{v}");
    let (status, v) = tool(OTHER, "dispatch_task", args).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let (_, v) = tool(OTHER, "coordination_manage", get).await;
    assert_eq!(v["proposal"]["starts"][0]["state"], "spent", "{v}");
}

/// Real cookie-session check for the Control Center plan-starts surface (#3491):
/// `GET /api/session` advertises `plan_start_approval_enabled` and
/// `ui_capabilities.{approval_resolve,work_proposal_decide}`, a stale preview
/// digest returns `409 plan_start_preview_changed` without approving anything,
/// the matching digest approves the start, and `work_proposal_starts_stop`
/// revokes it cleanly.
#[tokio::test]
async fn plan_start_session_switch_preview_changed_and_stop_over_cookie_session() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        "version: 2\nrules:\n  - name: dispatch_rate\n    type: rate_limit\n    tool: dispatch_task\n    \
         max_calls: 20\n    window_seconds: 600\n",
    )
    .unwrap();

    // 1. Switch off: GET /api/session advertises false and preview is refused.
    let mut cfg_off = config();
    cfg_off.home = dir.path().join("home-off");
    cfg_off.enforce_auth = true;
    cfg_off.policy_file = Some(policy.clone());
    cfg_off.human_identities = vec!["operator".into()];
    cfg_off.profiles.insert("operator".into(), "coordinator".into());
    cfg_off.plan_start_approval_enabled = false;
    let hub_off = TestHub::new(cfg_off);
    let cookie_off = hub_off.sign_in("operator").await;
    let sess_off = json_body(hub_off.send(get("/api/session", Some(&cookie_off), None)).await).await;
    assert_eq!(sess_off["plan_start_approval_enabled"], false, "{sess_off}");
    assert_eq!(sess_off["ui_capabilities"]["approval_resolve"], true, "{sess_off}");
    assert_eq!(sess_off["ui_capabilities"]["work_proposal_decide"], true, "{sess_off}");
    let csrf_off = sess_off["csrf_token"].as_str().unwrap().to_string();
    let resp = hub_off
        .send(post_json(
            "/api/tools/coordination_manage",
            &json!({
                "action": "work_proposal_start_preview",
                "params": { "proposal_id": "wp_000000000000", "decisions": [{ "index": 0, "approve": true }] }
            }),
            &[("cookie", cookie_off.as_str()), ("x-csrf-token", csrf_off.as_str())],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(resp).await["reason_code"], "plan_starts_disabled");

    // 2. Switch on: cookie session sees true, preview -> stale digest 409 -> confirm -> stop.
    let mut cfg_on = config();
    cfg_on.home = dir.path().join("home-on");
    cfg_on.enforce_auth = true;
    cfg_on.policy_file = Some(policy);
    cfg_on.human_identities = vec!["operator".into()];
    cfg_on.profiles.insert("operator".into(), "coordinator".into());
    cfg_on.plan_start_approval_enabled = true;
    let hub = TestHub::new(cfg_on);
    let tool = async |token: &str, name: &str, args: Value| {
        post(&hub, &format!("/api/tools/{name}"), token, args).await
    };
    let facts = json!({ "backends": ["agy"], "worktree_roots": [
        { "path": "/srv/work", "realpath": "/srv/work", "exists": true }] });
    let (status, v) = tool(BUILDER, "node_register", json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    for token in [BUILDER, OTHER] {
        let (status, v) = tool(token, "session_start", json!({ "kind": "interactive" })).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let plan = json!({ "action": "work_proposal_file", "params": { "title": "Plan", "items": [
        { "title": "One", "notes": "Inspect web/src.", "planned_run": {
            "agent": "builder-1", "node": "node-a", "backend": "agy", "cwd": "/srv/work/a" } }] } });
    let (status, v) = tool(OTHER, "coordination_manage", plan).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let pid = v["proposal"]["id"].clone();

    let cookie = hub.sign_in("operator").await;
    let sess = json_body(hub.send(get("/api/session", Some(&cookie), None)).await).await;
    assert_eq!(sess["plan_start_approval_enabled"], true, "{sess}");
    let csrf = sess["csrf_token"].as_str().unwrap().to_string();
    let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let click = async |action: &str, params: Value| {
        let body = json!({ "action": action, "params": params });
        let resp = hub.send(post_json("/api/tools/coordination_manage", &body, &headers)).await;
        let status = resp.status();
        (status, json_body(resp).await)
    };

    let decisions = json!([{ "index": 0, "approve": true }]);
    let (status, preview) =
        click("work_proposal_start_preview", json!({ "proposal_id": pid, "decisions": decisions })).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let sha = preview["preview"]["preview_sha256"].as_str().unwrap().to_string();
    assert!(preview["preview"]["starts"][0]["prompt"].as_str().unwrap().contains("Inspect web/src."));

    // Stale digest refuses with 409 plan_start_preview_changed and leaves item pending.
    let (status, stale) = click(
        "work_proposal_decide",
        json!({
            "proposal_id": pid,
            "decisions": decisions,
            "starts": { "expected_preview_sha256": "0".repeat(64) }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["reason_code"], "plan_start_preview_changed", "{stale}");
    let (_, still_pending) = click("work_proposal_get", json!({ "proposal_id": pid })).await;
    assert_eq!(still_pending["proposal"]["items"][0]["status"], "pending", "{still_pending}");

    // Matching digest approves and creates an active start.
    let (status, decided) = click(
        "work_proposal_decide",
        json!({
            "proposal_id": pid,
            "decisions": decisions,
            "starts": { "expected_preview_sha256": sha }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let tid = decided["proposal"]["items"][0]["task_id"].as_i64().unwrap();
    assert_eq!(decided["proposal"]["starts"][0]["state"], "active", "{decided}");

    // The lead (OTHER) gets one hub-plans inbox message telling it what was approved.
    let (status, mail) =
        tool(OTHER, "coordination_manage", json!({ "action": "message_inbox", "params": {} })).await;
    assert_eq!(status, StatusCode::OK, "{mail}");
    assert_eq!(mail["messages"].as_array().map(Vec::len), Some(1), "{mail}");
    assert_eq!(mail["messages"][0]["from_agent"], "hub-plans", "{mail}");
    assert_eq!(mail["messages"][0]["sender_kind"], "hub", "{mail}");

    // Stop starts revokes the active start and returns the updated starts list.
    let (status, stopped) =
        click("work_proposal_starts_stop", json!({ "proposal_id": pid, "reason": "pause" })).await;
    assert_eq!(status, StatusCode::OK, "{stopped}");
    assert_eq!(stopped["stopped_tasks"], json!([tid]), "{stopped}");
    assert_eq!(stopped["starts"][0]["state"], "stopped", "{stopped}");
}
